//go:build darwin || linux

package authcache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testEndpointは実利用のキャッシュと分離した短い一時パスを作り、macOSのソケット名長制限内でテストする。
func testEndpoint(t *testing.T) *Client {
	t.Helper()
	// macOSのUnixソケットのパス長制限に収まる短い一時パスを使う。
	dir, err := os.MkdirTemp("/tmp", "ovault-cache-test-")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { os.RemoveAll(dir) })
	return &Client{path: filepath.Join(dir, "session.sock")}
}

// forgetTestCachesはテスト専用ディレクトリだけのキャッシュを全消去し、実利用中の秘密を巻き込まない。
func forgetTestCaches(c *Client) error { return forgetAll(filepath.Dir(c.path)) }

// TestUnsafeCachePathsRejectedは公開権限やシンボリックリンクを持つ親・ソケットを拒否し、
// 安全でない接続先から秘密を受け取らないことを検証する。
func TestUnsafeCachePathsRejected(t *testing.T) {
	for _, kind := range []string{"public_directory", "symlink_directory", "public_socket", "symlink_socket"} {
		t.Run(kind, func(t *testing.T) {
			c, _ := startTestServer(t, time.Minute)

			switch kind {
			case "public_directory":
				dir := filepath.Dir(c.path)
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}

				t.Cleanup(func() {
					if err := os.Chmod(dir, 0700); err != nil {
						t.Error(err)
					}
				})
			case "symlink_directory":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(filepath.Dir(c.path), link); err != nil {
					t.Fatal(err)
				}

				c = &Client{path: filepath.Join(link, filepath.Base(c.path))}
			case "public_socket":
				if err := os.Chmod(c.path, 0666); err != nil {
					t.Fatal(err)
				}

				t.Cleanup(func() {
					if err := os.Chmod(c.path, 0600); err != nil {
						t.Error(err)
					}
				})
			case "symlink_socket":
				link := filepath.Join(filepath.Dir(c.path), "link.sock")
				if err := os.Symlink(c.path, link); err != nil {
					t.Fatal(err)
				}

				c = &Client{path: link}
			}

			if password, err := c.Get(); err == nil {
				clear(password)
				t.Fatal("安全でないパスからキャッシュを取得できました")
			}
		})
	}
}

// assertEndpointRemovedはキャッシュ消去後にソケットの名前が残っていないことを確認する。
func assertEndpointRemoved(t *testing.T, client *Client) {
	t.Helper()
	if _, err := os.Lstat(client.path); !os.IsNotExist(err) {
		t.Fatal("消去後もソケットが残っています", err)
	}
}
