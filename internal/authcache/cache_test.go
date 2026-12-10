//go:build darwin || linux || windows

package authcache

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"
)

// TestMainはテスト用実行ファイルを補助プロセスとしても起動できるよう分岐し、通常のテストでは全ケースを実行する。
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == HelperCommand {
		if err := RunHelper(os.Args[2]); err != nil {
			os.Exit(1)
		}

		os.Exit(0)
	}

	os.Exit(m.Run())
}

// startTestServerはテスト専用の接続先で期限付きキャッシュを起動し、
// 待受完了を確認して消去・終了待ちを後片付けへ登録する。
func startTestServer(t *testing.T, lifetime time.Duration) (*Client, <-chan error) {
	t.Helper()
	c := testEndpoint(t)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serve(c.path, []byte("abcdef"), lifetime, func() error {
			close(ready)
			return nil
		})
		close(done)
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatal("キャッシュサーバーを起動できませんでした", err)
	case <-time.After(3 * time.Second):
		t.Fatal("起動がタイムアウトしました")
	}

	t.Cleanup(func() {
		if err := c.Forget(); err != nil {
			t.Error(err)
		}

		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("キャッシュサーバーが終了しませんでした")
		}
	})
	return c, done
}

// TestCacheReadAndForgetはキャッシュの平文取得と消去を確認し、消去後に秘密が返らず接続先も残らないことを検証する。
func TestCacheReadAndForget(t *testing.T) {
	c, done := startTestServer(t, time.Minute)

	for range 2 {
		password, err := c.Get()
		if err != nil || string(password) != "abcdef" {
			t.Fatal("キャッシュを取得できませんでした", err)
		}

		clear(password)
	}

	if err := c.Forget(); err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	assertEndpointRemoved(t, c)
	password, err := c.Get()
	if err != nil || len(password) != 0 {
		t.Fatal("消去後のキャッシュが空ではありません", err)
	}
}

// TestForgetAllはテスト専用キャッシュへ全消去経路を実行し、その接続先から秘密を取得できなくなることを検証する。
func TestForgetAll(t *testing.T) {
	c, done := startTestServer(t, time.Minute)
	if err := forgetTestCaches(c); err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	password, err := c.Get()
	if err != nil || len(password) > 0 {
		t.Fatal("全消去後も認証キャッシュが利用できました", err)
	}
}

// TestCacheExpiresWithoutExtendingOnReadは期限内の取得は成功し、読み出しても記憶時間が延びず、
// 期限後はサーバーが終了して平文を返さないことを検証する。
func TestCacheExpiresWithoutExtendingOnRead(t *testing.T) {
	c, done := startTestServer(t, 300*time.Millisecond)
	password, err := c.Get()
	if err != nil || string(password) != "abcdef" {
		t.Fatal("期限内のキャッシュが取得できませんでした", err)
	}

	clear(password)

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("期限経過後もキャッシュが終了しませんでした")
	}

	password, err = c.Get()
	if err != nil || len(password) != 0 {
		t.Fatal("期限後もパスワードが返されました", err)
	}
}

// TestIdleConnectionCannotKeepCacheAliveは接続後に要求を送らない相手がいても、
// 期限切れ時にサーバーが終了することを検証する。
func TestIdleConnectionCannotKeepCacheAlive(t *testing.T) {
	c, done := startTestServer(t, 300*time.Millisecond)
	conn, err := dialEndpoint(c.path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未送信の接続によりキャッシュの寿命が延びています")
	}
}

// TestHelperStartsAndReplacesPasswordは実際の補助プロセスを起動し、
// 起動完了後の取得と新しいパスワードへの置換ができることを検証する。
func TestHelperStartsAndReplacesPassword(t *testing.T) {
	c, err := New(t.TempDir(), []byte("test-key"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := c.Forget(); err != nil {
			t.Error(err)
		}
	})

	for _, want := range []string{"abcdef", "new-password"} {
		password := []byte(want)
		if err := c.Remember(password, time.Minute); err != nil {
			t.Fatal(err)
		}

		clear(password)
		got, err := c.Get()
		if err != nil || string(got) != want {
			t.Fatal("補助プロセスのパスワードが一致しません", err)
		}

		clear(got)
	}
}

// TestCacheIdentityは保存先やキーファイルの内容が異なると別のキャッシュ識別子になり、
// 認証情報を共有しないことを確認する。
func TestCacheIdentity(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, []byte("key-a"))
	if err != nil {
		t.Fatal(err)
	}

	b, err := New(dir, []byte("key-b"))
	if err != nil {
		t.Fatal(err)
	}

	c, err := New(t.TempDir(), []byte("key-a"))
	if err != nil {
		t.Fatal(err)
	}

	if a.path == b.path || a.path == c.path {
		t.Fatal("別の鍵または保存先が同じキャッシュを共有しています")
	}
}

// TestResponseSizeIsBoundedは上限を超える応答ヘッダーを拒否し、
// 相手の指定した過大な平文バッファを確保しないことを検証する。
func TestResponseSizeIsBounded(t *testing.T) {
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], maxPasswordSize+1)
	if password, err := readPassword(bytes.NewReader(header[:])); err == nil || password != nil {
		t.Fatal("大きすぎる応答を拒否しませんでした")
	}
}

// TestHelperHonorsRequestedLifetimeは補助プロセスに指定した短い記憶時間が実際に適用され、
// 期限後は秘密が返らないことを検証する。
func TestHelperHonorsRequestedLifetime(t *testing.T) {
	c, err := New(t.TempDir(), []byte("ttl-key"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := c.Forget(); err != nil {
			t.Error(err)
		}
	})
	if err := c.Remember([]byte("abcdef"), time.Second); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(4 * time.Second)

	for time.Now().Before(deadline) {
		password, err := c.Get()
		clear(password)
		if err == nil && len(password) == 0 {
			return
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatal("指定した時間を過ぎても補助プロセスが記憶を保持しています")
}

// TestInvalidLifetimeRejectedはゼロ・負数・最大値超過の記憶時間で補助プロセスを起動できないことを検証する。
func TestInvalidLifetimeRejected(t *testing.T) {
	c, err := New(t.TempDir(), []byte("ttl-key"))
	if err != nil {
		t.Fatal(err)
	}

	for _, duration := range []time.Duration{0, -time.Second, MaxLifetime + time.Second} {
		if err := c.Remember([]byte("abcdef"), duration); err == nil {
			t.Fatal("不正な記憶時間を受け付けました", duration)
		}
	}
}

// TestExpiryClosesUnacknowledgedResponseは応答を受けても完了通知を返さない接続が、
// 期限切れ後のキャッシュ終了を妨げないことを検証する。
func TestExpiryClosesUnacknowledgedResponse(t *testing.T) {
	client, done := startTestServer(t, time.Second)
	conn, err := dialEndpoint(client.path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{'g'}); err != nil {
		t.Fatal(err)
	}

	password, err := readPassword(conn)
	defer clear(password)

	if err != nil || string(password) != "abcdef" {
		t.Fatal("期限内の応答を取得できませんでした", err)
	}

	// 応答確認を送らないクライアントでも、記憶時間を延長できない。
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("応答確認待ちでキャッシュの寿命が延びました")
	}
}

// TestWritePasswordBoundsは空の消去応答と最大長の送信を確認し、上限超過では切り詰めず何も送らずに拒否することを検証する。
func TestWritePasswordBounds(t *testing.T) {
	for _, size := range []int{0, maxPasswordSize, maxPasswordSize + 1, 65536} {
		password := bytes.Repeat([]byte{42}, size)
		var out bytes.Buffer
		err := writePassword(&out, password)
		if size > maxPasswordSize {
			if err == nil || out.Len() != 0 {
				t.Fatalf("上限超過のパスワードを送信しました: size=%d, bytes=%d, err=%v", size, out.Len(), err)
			}

			continue
		}

		if err != nil {
			t.Fatal(err)
		}

		got, err := readPassword(&out)
		if err != nil || !bytes.Equal(got, password) {
			t.Fatalf("応答の長さと内容が一致しません: size=%d, err=%v", size, err)
		}
		clear(got)
	}
}
