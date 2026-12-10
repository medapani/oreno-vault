//go:build windows

package cli

import (
	"context"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"

	"oreno-vault/internal/vault"
)

// consoleKeyRecordはWindowsのINPUT_RECORD内のKEY_EVENT_RECORDを同じ配置で保持する。
// テスト専用の非表示コンソールへキーを投入し、標準入力のパイプによる代用では検出できない問題を調べる。
type consoleKeyRecord struct {
	eventType uint16
	padding   uint16
	keyDown   int32
	repeat    uint16
	virtual   uint16
	scan      uint16
	character uint16
	control   uint32
}

// writeConsoleTestKeysは専用コンソールへUnicodeの押下・解放イベントを投入する。
// Enterは実際のキーと同じCRを使い、入力モードに応じた行末変換をWindows自身に行わせる。
func writeConsoleTestKeys(t *testing.T, input *os.File, value string) {
	t.Helper()
	// 拒否された長い回答の行末など、前のテストケースの残入力だけを専用コンソールから除く。
	if err := windows.FlushConsoleInputBuffer(windows.Handle(input.Fd())); err != nil {
		t.Fatal(err)
	}

	characters := utf16.Encode([]rune(value))
	records := make([]consoleKeyRecord, 0, len(characters)*2)
	for _, character := range characters {
		key := consoleKeyRecord{eventType: 1, keyDown: 1, repeat: 1, character: character}
		if character == '\r' {
			key.virtual = windows.VK_RETURN
		}

		records = append(records, key)
		key.keyDown = 0
		records = append(records, key)
	}

	var written uint32
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("WriteConsoleInputW")
	result, _, callErr := proc.Call(input.Fd(), uintptr(unsafe.Pointer(&records[0])), uintptr(len(records)), uintptr(unsafe.Pointer(&written)))
	if result == 0 {
		t.Fatal(callErr)
	}

	if int(written) != len(records) {
		t.Fatalf("キーの投入が途中で終了しました: %d/%d", written, len(records))
	}
}

// consoleTestModeは入力モードを取得し、失敗した場合に検証を中止する。
func consoleTestMode(t *testing.T, handle windows.Handle) uint32 {
	t.Helper()
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		t.Fatal(err)
	}

	return mode
}

// TestWindowsConsoleLineInputは独立コンソールで生入力・通常入力の双方からウィザードと厳密なyes確認を実行する。
// モード復元とパスワードの先読み防止も検証し、親プロセスの端末設定や実際のVaultには触れない。
func TestWindowsConsoleLineInput(t *testing.T) {
	if os.Getenv("VAULT_CONSOLE_INPUT_TEST_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsConsoleLineInput$")
		cmd.Env = append(os.Environ(), "VAULT_CONSOLE_INPUT_TEST_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE, HideWindow: true}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Windowsの行入力の検証に失敗しました: %v\n%s", err, output)
		}

		return
	}

	watcher, err := openTerminal()
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Close()
	handle := windows.Handle(watcher.input.Fd())
	original := consoleTestMode(t, handle)
	defer func() {
		if err := windows.SetConsoleMode(handle, original); err != nil {
			t.Error(err)
		}
	}()

	for _, raw := range []bool{false, true} {
		mode := original | windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT
		mode &^= windows.ENABLE_VIRTUAL_TERMINAL_INPUT
		if raw {
			mode &^= windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT
			mode |= windows.ENABLE_VIRTUAL_TERMINAL_INPUT
		}

		if err := windows.SetConsoleMode(handle, mode); err != nil {
			t.Fatal(err)
		}

		terminal, err := openTerminal()
		if err != nil {
			t.Fatal(err)
		}

		writeConsoleTestKeys(t, terminal.input, "2048\r1024\r100\r8\r5\ryes\rtest-secret\r")
		settings, err := runInitWizard(terminal, io.Discard, vault.DefaultSettings())
		if err != nil || settings.MaxTotalSize != 2048*vault.MiB || settings.CacheMinutes != 5 {
			t.Fatalf("設定のキー入力を読めませんでした（raw=%v）: %+v, %v", raw, settings, err)
		}

		want := mode | windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT
		want &^= windows.ENABLE_VIRTUAL_TERMINAL_INPUT
		if current := consoleTestMode(t, handle); current != want {
			t.Fatalf("通常入力モードになっていません: %#x, want %#x", current, want)
		}

		if err := terminal.Close(); err != nil {
			t.Fatal(err)
		}

		if current := consoleTestMode(t, handle); current != mode {
			t.Fatalf("入力モードが復元されていません: %#x, want %#x", current, mode)
		}

		// ウィザードが次の秘密入力を先読みせず、Fd経由では通常入力のモードを適用しないことを確認する。
		passwordTerminal, err := openTerminal()
		if err != nil {
			t.Fatal(err)
		}

		password, err := term.ReadPassword(int(passwordTerminal.Fd()))
		matches := string(password) == "test-secret"
		clear(password)
		if err != nil || !matches || passwordTerminal.inputMode != nil {
			t.Fatalf("パスワード入力に干渉しました（raw=%v）: %v", raw, err)
		}

		if err := passwordTerminal.Close(); err != nil {
			t.Fatal(err)
		}

		for _, answer := range []string{"yes", "YES", "yes ", "no", ""} {
			terminal, err := openTerminal()
			if err != nil {
				t.Fatal(err)
			}

			writeConsoleTestKeys(t, terminal.input, answer+"\r")
			err = readBalseConfirmation(terminal, io.Discard, resetTargets{dir: "/test/store", key: "/test/key"})
			if (err == nil) != (answer == "yes") {
				t.Fatalf("yes確認の結果が不正です（raw=%v, answer=%q）: %v", raw, answer, err)
			}

			if err := terminal.Close(); err != nil {
				t.Fatal(err)
			}

			if current := consoleTestMode(t, handle); current != mode {
				t.Fatalf("yes確認後にモードが復元されていません: %#x, want %#x", current, mode)
			}
		}
	}
}
