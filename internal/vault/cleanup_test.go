package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTemporaryFileCleanupは正常な削除と再実行を確認し、削除できない対象は原因を返して内容を残すことを検証する。
func TestTemporaryFileCleanup(t *testing.T) {
	dir := settingsTestDir(t)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := os.WriteFile(filepath.Join(dir, "temporary"), []byte("encrypted"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := removeTemporaryFile(root, "temporary"); err != nil {
		t.Fatal(err)
	}

	if _, err := root.Lstat("temporary"); !os.IsNotExist(err) {
		t.Fatal("未確定ファイルが削除されていません", err)
	}

	if err := removeTemporaryFile(root, "temporary"); err != nil {
		t.Fatal("削除済みの対象を失敗扱いにしました", err)
	}

	if err := root.Mkdir("blocked", 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "blocked", "keep"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := removeTemporaryFile(root, "blocked"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatal("後片付けの失敗と対象名を報告しませんでした", err)
	}

	if got, err := os.ReadFile(filepath.Join(dir, "blocked", "keep")); err != nil || string(got) != "keep" {
		t.Fatal("削除できない対象の内容を変更しました", err)
	}
}
