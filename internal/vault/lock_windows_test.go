//go:build windows

package vault

import (
	"path/filepath"
	"testing"
)

// TestWindowsLockAndReleaseは同じ保存先の二重ロックを拒否し、
// ハンドルを閉じた後は同じロックファイルで再取得できることを確認する。
func TestWindowsLockAndRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ovault")
	first, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}

	if second, err := Open(path, false); err == nil {
		second.Close()
		first.Close()
		t.Fatal("同じ保存先の二重ロックを許可しました")
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := Open(path, false)
	if err != nil {
		t.Fatalf("終了後の再ロックに失敗しました: %v", err)
	}

	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}
