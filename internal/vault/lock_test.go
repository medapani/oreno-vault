//go:build darwin || linux

package vault

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestLockHolderProcessは子プロセスでロックを保持し、シグナル終了時のOSによる解放を検証する。
func TestLockHolderProcess(t *testing.T) {
	dir := os.Getenv("VAULT_TEST_LOCK_DIR")
	if dir == "" {
		return
	}

	s, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	fmt.Println("ready")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// TestLockReleasedAfterProcessExitは別プロセスの排他を確認し、
// シグナル終了後はロックファイルを残したまま再取得できることを検証する。
func TestLockReleasedAfterProcessExit(t *testing.T) {
	for _, signal := range []os.Signal{os.Interrupt, os.Kill} {
		t.Run(signal.String(), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}

			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestLockHolderProcess$")
			cmd.Env = append(os.Environ(), "VAULT_TEST_LOCK_DIR="+dir)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()

			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}

			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if waited {
					return
				}

				if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
					t.Error(err)
				}

				var exitErr *exec.ExitError
				if err := cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
					t.Error(err)
				}
			}()

			scanner := bufio.NewScanner(stdout)
			if !scanner.Scan() || scanner.Text() != "ready" {
				t.Fatal("子プロセスがロックを取得できませんでした")
			}

			if s, err := Open(dir, false); err == nil {
				s.Close()
				t.Fatal("別プロセスとの同時操作が許可されました")
			}

			if err := cmd.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}

			waitErr := cmd.Wait()
			waited = true
			var exitErr *exec.ExitError
			if !errors.As(waitErr, &exitErr) {
				t.Fatalf("子プロセスがシグナルで終了しませんでした: %v", waitErr)
			}

			if err := ctx.Err(); err != nil {
				t.Fatal("子プロセスの終了待機がタイムアウトしました", err)
			}

			status, ok := exitErr.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != signal {
				t.Fatalf("指定したシグナルで終了しませんでした: %v", exitErr)
			}

			if _, err := os.Stat(filepath.Join(dir, lockName)); err != nil {
				t.Fatal("ロックファイルが残っていません", err)
			}

			s, err := Open(dir, false)
			if err != nil {
				t.Fatal("終了後にロックを取得できませんでした", err)
			}

			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestExistingLockFileはロックファイルが実行後に残る状態でも、同時操作がなければ再利用できることを確認する。
func TestExistingLockFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	// 終了後に残ったロックファイルの存在だけでは、次の操作を拒否しない。
	if err := os.WriteFile(filepath.Join(dir, lockName), nil, 0600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestUnsafeLockFilesRejectedは公開権限・シンボリックリンク・ハードリンク・特殊ファイルのロック対象を拒否し、
// リンク先も変更しないことを検証する。
func TestUnsafeLockFilesRejected(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo", "public", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}

			path := filepath.Join(dir, lockName)
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("変更しない"), 0600); err != nil {
				t.Fatal(err)
			}

			var err error

			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "public":
				err = os.WriteFile(path, nil, 0600)
				if err == nil {
					err = os.Chmod(path, 0644)
				}
			case "directory":
				err = os.Mkdir(path, 0700)
			}

			if err != nil {
				t.Fatal(err)
			}

			if s, err := Open(dir, false); err == nil {
				s.Close()
				t.Fatal("安全でないロックファイルが許可されました")
			}

			data, err := os.ReadFile(target)
			if err != nil || string(data) != "変更しない" {
				t.Fatal("リンク先が変更されました", err)
			}
		})
	}
}

// TestResetRejectsLateLockAcquisitionはbalse前に旧ロックを開いた処理が、削除後に排他を取得しても
// 実体照合で拒否され、新しいロックを使う処理と同じデータを並行操作できないことを検証する。
func TestResetRejectsLateLockAcquisition(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	s, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.root.Close()
	defer func() {
		if s.lockFile != nil {
			s.lockFile.Close()
		}
	}()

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

	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}

	if err := s.RemoveResetLock(); err != nil {
		t.Fatal(err)
	}

	// Closeを二度呼ばないようハンドルの所有権をこの試験内で明示的に移す。
	if err := s.lockFile.Close(); err != nil {
		t.Fatal(err)
	}

	s.lockFile = nil

	if err := unix.Flock(int(old.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("旧実体への遅延取得を再現できません", err)
	}

	stale := &Store{root: root, lockFile: old}
	if err := stale.validateLockFile(); err == nil {
		t.Fatal("削除後に取得した旧ロックを許可しました")
	}
}
