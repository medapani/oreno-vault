package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/vault"
)

// TestMainはCLIテスト用実行ファイルから認証キャッシュの補助プロセスを起動できるようにし、通常時はテストを実行する。
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == authcache.HelperCommand {
		if err := authcache.RunHelper(os.Args[2]); err != nil {
			os.Exit(1)
		}

		os.Exit(0)
	}

	os.Exit(m.Run())
}

type testPasswordCache struct {
	password           []byte
	remembers, forgets int
	lifetime           time.Duration
}

// Getはテスト用キャッシュの平文をコピーして返し、呼び出し側の消去が保持中の値を壊さないようにする。
func (c *testPasswordCache) Get() ([]byte, error) {
	return bytes.Clone(c.password), nil
}

// Rememberはテスト用の平文と記憶時間を置き換え、記憶回数を記録して認証経路の検証に使う。
func (c *testPasswordCache) Remember(password []byte, lifetime time.Duration) error {
	c.lifetime = lifetime
	clear(c.password)
	c.password = bytes.Clone(password)
	c.remembers++
	return nil
}

// Forgetはテスト用の保持領域を消去して空にし、消去回数を記録する。
func (c *testPasswordCache) Forget() error {
	clear(c.password)
	c.password = nil
	c.forgets++
	return nil
}

// TestAuthenticationCacheは正常・古い・不正なキャッシュと入力の組み合わせについて、
// 認証結果と問い合わせ・記憶・消去の回数を検証する。
func TestAuthenticationCache(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	key, err := loadKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	s, err := vault.Open(c.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, tc := range []struct {
		name                                    string
		cached                                  string
		input                                   string
		wantPrompts, wantRemembers, wantForgets int
		wantError                               bool
	}{
		{name: "first_auth", input: "abcdef", wantPrompts: 1, wantRemembers: 1},
		{name: "cache_hit", cached: "abcdef"},
		{name: "stale_cache", cached: "old-password", input: "abcdef", wantPrompts: 1, wantRemembers: 1, wantForgets: 1},
		{name: "wrong_password", input: "incorrect", wantPrompts: 1, wantError: true},
		{name: "bypass", cached: "abcdef", input: "abcdef", wantPrompts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := &testPasswordCache{password: []byte(tc.cached)}
			var active passwordCache = cache
			if tc.name == "bypass" {
				active = nil
			}

			prompts := 0
			password, err := authenticate(s, key, active, func() ([]byte, error) {
				prompts++
				if tc.input == "" {
					return nil, errors.New("パスワード入力は不要なはずです")
				}

				return []byte(tc.input), nil
			}, io.Discard)
			defer clear(password)
			defer clear(cache.password)

			if (err != nil) != tc.wantError {
				t.Fatalf("認証結果が期待と異なります: %v", err)
			}

			if prompts != tc.wantPrompts || cache.remembers != tc.wantRemembers || cache.forgets != tc.wantForgets {
				t.Fatalf("入力=%d, 保持=%d, 消去=%d", prompts, cache.remembers, cache.forgets)
			}
		})
	}
}

// newCachedCLIは一時Vaultを初期化してテスト専用パスワードをキャッシュへ登録し、実利用と分離したCLI認証試験を用意する。
func newCachedCLI(t *testing.T) (*testCLI, *authcache.Client) {
	if !authcache.Supported() {
		t.Skip("このOSでは認証キャッシュ未対応")
	}

	t.Helper()
	c := newTestCLI(t)
	c.must("", "init")
	key, err := loadKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	cache, err := authcache.New(c.dir, key)
	if err != nil {
		t.Fatal(err)
	}

	if err := cache.Remember([]byte("abcdef"), time.Minute); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := cache.Forget(); err != nil {
			t.Error(err)
		}
	})
	return c, cache
}

// TestCLICachedAuthenticationは別のCLI実行からキャッシュを利用して認証でき、
// 毎回の端末入力を必要としないことを確認する。
func TestCLICachedAuthentication(t *testing.T) {
	c, _ := newCachedCLI(t)
	c.base = []string{"--dir", c.dir, "--key-file", c.key}
	c.must("キャッシュで保存", "note", "memo")
	if got := c.must("", "get", "memo"); got != "キャッシュで保存" {
		t.Fatalf("別のコマンドでキャッシュを利用できませんでした: %q", got)
	}
}

// TestPasswordFileOverridesCacheはキャッシュが利用可能でも明示されたパスワードファイルを優先し、
// 誤ったファイル内容で認証を通さないことを検証する。
func TestPasswordFileOverridesCache(t *testing.T) {
	c, _ := newCachedCLI(t)
	if err := os.WriteFile(c.password, []byte("wrong-password"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "list"); err == nil {
		t.Fatal("パスワードファイルよりもキャッシュが優先されました")
	}
}

// TestPasswordChangeInvalidatesCacheはパスワード変更時に旧キャッシュが消去され、古い認証情報を返さないことを検証する。
func TestPasswordChangeInvalidatesCache(t *testing.T) {
	c, cache := newCachedCLI(t)
	next := c.password + ".new"
	if err := os.WriteFile(next, []byte("new-password"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "--new-password-file", next, "passwd")
	password, err := cache.Get()
	defer clear(password)

	if err != nil || len(password) > 0 {
		t.Fatal("変更前のパスワードがキャッシュに残っています", err)
	}

	if err := os.WriteFile(c.password, []byte("new-password"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "list")
}

// TestNoCacheOptionはno-cacheオプションを解析し、指定されたフラグが有効になることを確認する。
func TestNoCacheOption(t *testing.T) {
	opts, _, err := parse([]string{"--no-cache", "list"}, io.Discard)
	if err != nil || !opts.noCache {
		t.Fatal("--no-cacheを指定できませんでした", err)
	}
}
