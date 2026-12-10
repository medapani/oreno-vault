package vault

import (
	"os"
	"path/filepath"
	"testing"
)

// TestResetLockRejectsOldHandleは全削除前に開いた旧ハンドルを保持し、
// ロック削除後および再作成後に旧実体での操作が拒否され、新しい排他が維持されることを検証する。
func TestResetLockRejectsOldHandle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	s, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.RemoveResetLock(); err == nil {
		t.Fatal("データ削除前にロックを削除できました")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	old, err := root.OpenFile(lockName, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	stale := &Store{root: root, lockFile: old}

	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}

	if err := s.RemoveResetLock(); err != nil {
		t.Fatal(err)
	}

	if err := stale.validateLockFile(); err == nil {
		t.Fatal("削除済みロックの旧ハンドルを許可しました")
	}

	fresh, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()

	if err := stale.validateLockFile(); err == nil {
		t.Fatal("再作成後に旧ハンドルを許可しました")
	}

	if err := fresh.validateLockFile(); err != nil {
		t.Fatal("新しいロックを拒否しました", err)
	}

	if another, err := Open(dir, false); err == nil {
		another.Close()
		t.Fatal("新しいロックの排他が機能していません")
	}
}
