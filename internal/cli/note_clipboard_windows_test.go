//go:build windows

package cli

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestWindowsNoteClipboardMemoryCopyは自身が確保した領域だけで、Global系APIと安全なコピーの組み合わせを検証する。
// 実際のOSクリップボードは開かず、ユーザーの内容・履歴・他アプリのデータに触れない。
func TestWindowsNoteClipboardMemoryCopy(t *testing.T) {
	text := strings.Repeat("日本語😀\tvalue\r\n", 100)
	data := noteClipboardTestBytes(text)
	allocate := noteClipboardKernel32.NewProc("GlobalAlloc")
	free := noteClipboardKernel32.NewProc("GlobalFree")
	value, _, callErr := allocate.Call(2, uintptr(len(data))) // GMEM_MOVEABLE。
	handle, err := noteClipboardResult(value, callErr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		value, _, err := free.Call(handle)
		if value != 0 {
			t.Error("テスト用領域を解放できません", err)
		}
	}()

	size, err := sizeNoteClipboard(handle)
	if err != nil || size < uintptr(len(data)) || size > uintptr(maxNoteClipboardBytes) {
		t.Fatal("テスト用領域のサイズが不正です", err)
	}

	address, err := lockNoteClipboard(handle)
	if err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			if err := unlockNoteClipboard(handle); err != nil {
				t.Error(err)
			}
		}
	}()

	var written uintptr
	if err := windows.WriteProcessMemory(windows.CurrentProcess(), address, &data[0], uintptr(len(data)), &written); err != nil || written != uintptr(len(data)) {
		t.Fatal("テスト用領域へ入力を設定できません", err)
	}

	copied := make([]byte, int(size))
	defer clear(copied)
	if err := copyNoteClipboard(address, copied); err != nil {
		t.Fatal(err)
	}

	got, err := decodeNoteClipboardText(copied)
	if err != nil || got != text {
		t.Fatal("OS所有領域と同じコピー経路で本文が変わりました", err)
	}

	// 最後のロックを解除したGlobalUnlockはゼロを返すため、それを正常終了と扱えることも検証する。
	if err := unlockNoteClipboard(handle); err != nil {
		t.Fatal(err)
	}
	locked = false
}

// TestWindowsNoteClipboardResultはAPI成功時の古いlast-errorを無視し、ゼロ戻り値では必ず失敗することを検証する。
func TestWindowsNoteClipboardResult(t *testing.T) {
	if value, err := noteClipboardResult(1, windows.ERROR_ACCESS_DENIED); value != 1 || err != nil {
		t.Fatal("成功した戻り値よりlast-errorを優先しました", err)
	}

	for _, callErr := range []error{nil, windows.ERROR_SUCCESS, windows.ERROR_ACCESS_DENIED} {
		if value, err := noteClipboardResult(0, callErr); value != 0 || err == nil {
			t.Fatal("ゼロ戻り値を成功として扱いました")
		}
	}
}
