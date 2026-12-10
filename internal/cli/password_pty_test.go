//go:build darwin || linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"oreno-vault/internal/vault"
)

// TestPasswordTerminalProcessは専用セッションの子プロセスで実際のinitと通常終了処理を実行する。
// パスは親テストの一時領域だけを受け取り、認証キャッシュの生成も無効にする。
func TestPasswordTerminalProcess(_ *testing.T) {
	if os.Getenv("OVAULT_PASSWORD_TEST_CHILD") != "1" {
		return
	}
	root := os.Getenv("OVAULT_PASSWORD_TEST_ROOT")
	err := Run([]string{"--dir", filepath.Join(root, "store"), "--key-file", filepath.Join(root, "keys", "personal.key"), "--no-cache", "init", "--defaults"}, os.Stdin, os.Stdout, os.Stderr, "test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	fmt.Fprintln(os.Stdout, "PASSWORD_TEST_FINISHED")
	control := os.NewFile(3, "control")
	_, _ = io.Copy(io.Discard, control)
	_ = control.Close()
	os.Exit(ExitCode(err))
}

// readPasswordTestOutputは親側を非待機で読み、入力待ちの子プロセスと相互待ちしないようにする。
func readPasswordTestOutput(t *testing.T, fd int, output *bytes.Buffer) {
	t.Helper()
	var data [2048]byte
	for {
		n, err := unix.Read(fd, data[:])
		if n > 0 {
			output.Write(data[:n])
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EIO) || n == 0 {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// waitPasswordTestPromptはプロンプトだけでなくECHO・ECHONLの無効化を観測してから入力・シグナル送信へ進む。
func waitPasswordTestPrompt(t *testing.T, master, slave int, output *bytes.Buffer, prompt string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		readPasswordTestOutput(t, master, output)
		mode, err := unix.IoctlGetTermios(slave, passwordGetTermios)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(output.String(), prompt) && mode.Lflag&(unix.ECHO|unix.ECHONL) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("非表示の入力待ちを観測できません", output.String())
}

// TestPasswordTerminalRestoresAfterExitはCtrl+C・SIGTERM・確認中断・成功で復元とロック解放を検証する。
func TestPasswordTerminalRestoresAfterExit(t *testing.T) {
	for _, name := range []string{"ctrl_c", "sigint", "sigterm", "confirm_ctrl_c", "confirm_sigterm", "ctrl_z", "success"} {
		t.Run(name, func(t *testing.T) {
			root := privateTestDir(t)
			master, slave := openPasswordTestPTY(t)
			masterFD, slaveFD := int(master.Fd()), int(slave.Fd())
			if err := unix.SetNonblock(masterFD, true); err != nil {
				t.Fatal(err)
			}
			original, err := unix.IoctlGetTermios(slaveFD, passwordGetTermios)
			if err != nil {
				t.Fatal(err)
			}
			original.Lflag |= unix.ECHO | unix.ECHONL
			if err := unix.IoctlSetTermios(slaveFD, passwordSetTermios, original); err != nil {
				t.Fatal(err)
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPasswordTerminalProcess$")
			cmd.Env = append(os.Environ(), "OVAULT_PASSWORD_TEST_CHILD=1", "OVAULT_PASSWORD_TEST_ROOT="+root)
			controlRead, controlWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer controlRead.Close()
			defer controlWrite.Close()
			cmd.ExtraFiles = []*os.File{controlRead}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = controlWrite.Close()
					_ = master.Close()
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			var output bytes.Buffer
			waitPasswordTestPrompt(t, masterFD, slaveFD, &output, "新しいパスワード:")
			sample := "日本語😀pass"
			if strings.HasPrefix(name, "confirm_") || name == "success" {
				if _, err := unix.Write(masterFD, []byte(sample+"\n")); err != nil {
					t.Fatal(err)
				}
				waitPasswordTestPrompt(t, masterFD, slaveFD, &output, "再入力:")
			}
			want := 130
			switch name {
			case "success":
				want = 0
				_, err = unix.Write(masterFD, []byte(sample+"\n"))
			case "ctrl_c", "confirm_ctrl_c":
				_, err = unix.Write(masterFD, []byte("secret-partial\x03"))
			case "ctrl_z":
				want = 128 + int(syscall.SIGTSTP)
				_, err = unix.Write(masterFD, []byte("secret-partial\x1a"))
			default:
				if _, err = unix.Write(masterFD, []byte("secret-partial")); err == nil {
					sig := syscall.SIGINT
					if strings.Contains(name, "sigterm") {
						sig, want = syscall.SIGTERM, 143
					}
					err = cmd.Process.Signal(sig)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			// セッションリーダーの終了でPTYが失効する前に、復元済みの設定を親から検査する。
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(output.String(), "PASSWORD_TEST_FINISHED") && time.Now().Before(deadline) {
				readPasswordTestOutput(t, masterFD, &output)
				time.Sleep(5 * time.Millisecond)
			}
			if !strings.Contains(output.String(), "PASSWORD_TEST_FINISHED") {
				t.Fatal("入力処理が終了しません", output.String())
			}
			if strings.Contains(output.String(), sample) || strings.Contains(output.String(), "secret-partial") {
				t.Fatal("秘密入力がエコーされました")
			}
			after, err := unix.IoctlGetTermios(slaveFD, passwordGetTermios)
			if err != nil || !reflect.DeepEqual(original, after) {
				t.Fatal("端末設定が元へ戻っていません", err)
			}
			s, err := vault.Open(filepath.Join(root, "store"), false)
			if err != nil {
				t.Fatal("終了後のロックを再取得できません", err)
			}
			s.Close()
			if want != 0 {
				if _, err := os.Stat(filepath.Join(root, "keys", "personal.key")); !os.IsNotExist(err) {
					t.Fatal("中断・失敗で鍵を作成しました", err)
				}
				if _, err := unix.Write(masterFD, []byte("\n")); err != nil {
					t.Fatal(err)
				}
				if err := unix.SetNonblock(slaveFD, true); err != nil {
					t.Fatal(err)
				}
				var remaining [128]byte
				var n int
				deadline := time.Now().Add(time.Second)
				for time.Now().Before(deadline) {
					n, err = unix.Read(slaveFD, remaining[:])
					if !errors.Is(err, unix.EAGAIN) {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}

				if err != nil || string(remaining[:n]) != "\n" {
					t.Fatal("部分パスワードが次の入力へ残りました", err)
				}
			}
			_ = controlWrite.Close()
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			var waitErr error
		waitLoop:
			for {
				select {
				case waitErr = <-done:
					break waitLoop
				case <-ctx.Done():
					_ = master.Close()
					waitErr = <-done
					break waitLoop
				case <-time.After(5 * time.Millisecond):
					readPasswordTestOutput(t, masterFD, &output)
				}
			}
			if ctx.Err() != nil || cmd.ProcessState.ExitCode() != want || want == 0 && waitErr != nil {
				t.Fatalf("子プロセスが正しく終了しません: want=%d err=%v", want, waitErr)
			}

		})
	}
}

// TestPasswordTerminalFlagsは入力用FD自身の非待機フラグとtermiosが正確に戻ることを検証する。
func TestPasswordTerminalFlags(t *testing.T) {
	_, slave := openPasswordTestPTY(t)
	fd := slave.Fd()
	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	original, err := unix.IoctlGetTermios(int(fd), passwordGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	input, err := newPasswordInput(fd)
	if input != nil {
		defer func() {
			if err := input.restore(); err != nil {
				t.Error(err)
			}
		}()
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := input.restore(); err != nil {
		t.Fatal(err)
	}
	after, err := unix.IoctlGetTermios(int(fd), passwordGetTermios)
	if err != nil || !reflect.DeepEqual(original, after) {
		t.Fatal("端末設定が戻っていません", err)
	}
	got, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil || got != flags {
		t.Fatal("FDフラグが戻っていません", err)
	}
}
