//go:build windows

package authcache

import (
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	winio "github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// testEndpointは一時保存先とランダム値からテスト専用のパイプ名を生成し、実利用の接続先との衝突を避ける。
func testEndpoint(t *testing.T) *Client {
	t.Helper()
	client, err := New(t.TempDir(), []byte(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}

	return client
}

// forgetTestCachesは指定されたテスト用パイプだけを消去対象へ絞り、実利用中のキャッシュに要求を送らない。
func forgetTestCaches(c *Client) error {
	return forgetAllMatching(func(path string) bool { return path == c.path })
}

// TestWindowsPipeACLは利用者専用のACLだけを受理し、公開許可・別所有者・DACLなしのパイプを拒否することを検証する。
func TestWindowsPipeACL(t *testing.T) {
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, descriptor string
		valid            bool
	}{
		{"private", "O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")", true},
		{"public", "O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")(A;;GR;;;WD)", false},
		{"other_owner", "O:SYD:P(A;;GA;;;" + sid.String() + ")", false},
		{"no_dacl", "O:" + sid.String(), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(test.descriptor)
			if err != nil {
				t.Fatal(err)
			}

			err = validatePipeACL(sd, sid)
			if (err == nil) != test.valid {
				t.Fatalf("ACLの検証結果が不正です: %v", err)
			}
		})
	}
}

// TestWindowsPipeNamesAreScopedToUserはユーザー固有のローカル名だけを許可し、
// リモート名・無関係な名・不正なIDを拒否することを検証する。
func TestWindowsPipeNamesAreScopedToUser(t *testing.T) {
	client := testEndpoint(t)
	if err := validHelperEndpoint(client.path); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{`\\remote\pipe\cache`, `\\.\pipe\unrelated`, client.path + "extra", client.path[:len(client.path)-1] + "z"} {
		if err := validHelperEndpoint(path); err == nil {
			t.Fatalf("不正なパイプ名を許可しました: %q", path)
		}
	}
}

// TestWindowsPipeCannotBeClaimedTwiceはすでに待受中の名前で別サーバーを作れず、
// 同名パイプの先取りを拒否することを検証する。
func TestWindowsPipeCannotBeClaimedTwice(t *testing.T) {
	client := testEndpoint(t)
	listener, err := listenEndpoint(client.path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	duplicate, err := listenEndpoint(client.path)
	if err == nil {
		duplicate.Close()
		t.Fatal("同名パイプの先取りを拒否しませんでした")
	}
}

// TestWindowsRejectsPublicPipeBeforeRequestは公開ACLの偽サーバーへ接続しても、
// 要求を送る前に検証失敗で接続を閉じることを確認する。
func TestWindowsRejectsPublicPipeBeforeRequest(t *testing.T) {
	client := testEndpoint(t)
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}

	listener, err := winio.ListenPipe(client.path, &winio.PipeConfig{SecurityDescriptor: "O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")(A;;GA;;;WD)"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	received := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- err
			return
		}
		defer conn.Close()

		if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
			received <- err
			return
		}
		var request [1]byte
		n, err := conn.Read(request[:])
		if n != 0 {
			err = errors.New("安全でないパイプに要求を送信しました")
		}

		received <- err
	}()
	if password, err := client.Get(); err == nil {
		clear(password)
		t.Fatal("公開パイプを信用しました")
	}

	select {
	case err := <-received:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("要求を送らずに接続を閉じませんでした: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("検証に失敗した接続が閉じられませんでした")
	}
}

// TestWindowsForgetAllSelectedCachesはテストの選択条件に一致するキャッシュだけが消去され、
// 対象外のキャッシュは利用できることを確認する。
func TestWindowsForgetAllSelectedCaches(t *testing.T) {
	first, doneFirst := startTestServer(t, time.Minute)
	second, doneSecond := startTestServer(t, time.Minute)
	other, _ := startTestServer(t, time.Minute)
	// テスト対象以外の実利用中のキャッシュには触れない。
	if err := forgetAllMatching(func(path string) bool { return path == first.path || path == second.path }); err != nil {
		t.Fatal(err)
	}

	for _, done := range []<-chan error{doneFirst, doneSecond} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("消去対象のキャッシュが終了しませんでした")
		}
	}

	password, err := other.Get()
	defer clear(password)

	if err != nil || string(password) != "abcdef" {
		t.Fatal("対象外のキャッシュを消去しました", err)
	}
}

// assertEndpointRemovedはキャッシュ終了後に同名パイプを再作成でき、古い待受ハンドルが残っていないことを確認する。
func assertEndpointRemoved(t *testing.T, client *Client) {
	t.Helper()
	// 古いパイプの最後のハンドルが閉じられ、同名で新規作成できることを確認する。
	listener, err := listenEndpoint(client.path)
	if err != nil {
		t.Fatalf("消去後もパイプを作り直せません: %v", err)
	}

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}
