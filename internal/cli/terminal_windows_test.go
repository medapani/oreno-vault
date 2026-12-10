//go:build windows

package cli

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestWindowsConsoleUnicodeは子プロセスのコンソールを使い、入力ハンドルが端末として認識され、
// 日本語がCP932でもUnicode出力で文字化けしないことを検証する。
func TestWindowsConsoleUnicode(t *testing.T) {
	if os.Getenv("VAULT_CONSOLE_TEST_CHILD") != "1" {
		// 親のコードページや画面を変更しないよう、独立した非表示コンソールで検証する。
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsConsoleUnicode$")
		cmd.Env = append(os.Environ(), "VAULT_CONSOLE_TEST_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE, HideWindow: true}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Windowsコンソールの検証に失敗しました: %v\n%s", err, output)
		}

		return
	}

	if err := windows.SetConsoleOutputCP(932); err != nil {
		t.Fatal(err)
	}

	terminal, err := openTerminal()
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()

	if !isTerminalInput(terminal.input) {
		t.Fatal("Windowsコンソールの入力を端末として認識できませんでした")
	}

	handle := windows.Handle(terminal.output.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		t.Fatalf("Goがコンソールを認識するための読み取り権限がありません: %v", err)
	}

	if err := windows.SetConsoleCursorPosition(handle, windows.Coord{}); err != nil {
		t.Fatal(err)
	}

	if _, err := terminal.Write([]byte("日本語のパスワード")); err != nil {
		t.Fatal(err)
	}

	// フォントの描画結果ではなく、画面バッファへ正しいUnicodeが書かれたことを確認する。
	var character uint16
	var read uint32
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleOutputCharacterW")
	result, _, callErr := proc.Call(uintptr(handle), uintptr(unsafe.Pointer(&character)), 1, 0, uintptr(unsafe.Pointer(&read)))
	if result == 0 {
		t.Fatal(callErr)
	}

	if read != 1 || character != '日' {
		t.Fatalf("CP932のコンソールで日本語が文字化けしました: U+%04X", character)
	}
}
