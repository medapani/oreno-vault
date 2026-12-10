//go:build darwin || linux

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDirectoryRejectsFIFOAndRootSymlinkは登録元ルートのシンボリックリンクとツリー内のFIFOを拒否し、
// リンク追跡や特殊ファイルでの待機を避けることを検証する。
func TestDirectoryRejectsFIFOAndRootSymlink(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	source := filepath.Join(c.parent, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}

	alias := filepath.Join(c.parent, "alias")
	if err := os.Symlink(source, alias); err != nil {
		if os.IsPermission(err) {
			t.Skip("シンボリックリンク作成権限がありません")
		}

		t.Fatal(err)
	}

	if _, err := c.run("", "add", "alias", alias+"/"); err == nil {
		t.Fatal("ルートのシンボリックリンクを登録しました")
	}

	if err := unix.Mkfifo(filepath.Join(source, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "add", "fifo", source); err == nil {
		t.Fatal("FIFOを含むディレクトリを登録しました")
	}
}
