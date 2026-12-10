//go:build windows

package cli

import (
	"errors"
	"io"
	"os"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var passwordReadConsoleInput = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")

// passwordKeyRecordはINPUT_RECORDのKEY_EVENT_RECORDと同じ配置でキー入力を受け取る。
type passwordKeyRecord struct {
	eventType uint16
	padding   uint16
	keyDown   int32
	repeat    uint16
	virtual   uint16
	scan      uint16
	character uint16
	control   uint32
}

// windowsPasswordInputはコンソール設定とUTF-16の途中状態を保持し、読取goroutineを残さず入力する。
type windowsPasswordInput struct {
	handle   windows.Handle
	original uint32
	record   passwordKeyRecord
	high     rune
	buffer   [utf8.UTFMax]byte
}

// passwordSignalsはCtrl+C・Ctrl+Breakと、Windowsが終了前に通知するSIGTERMを受け付ける。
// ウィンドウ終了・ログオフ・シャットダウンではOSの強制終了期限そのものは延長できない。
func passwordSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }

// newPasswordInputは元のモードを保存し、エコー・行入力・VT入力を無効にして制御文字処理を有効にする。
// Ctrl+CはGoのシグナル通知へ渡し、Enter・Backspace・Unicodeは入力イベントから同期して処理する。
func newPasswordInput(fd uintptr) (passwordInput, error) {
	handle := windows.Handle(fd)
	var original uint32
	if err := windows.GetConsoleMode(handle, &original); err != nil {
		return nil, err
	}

	input := &windowsPasswordInput{handle: handle, original: original}
	mode := original &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_VIRTUAL_TERMINAL_INPUT)
	mode |= windows.ENABLE_PROCESSED_INPUT
	return input, windows.SetConsoleMode(handle, mode)
}

// nextは入力イベントがある場合だけ1件読み、入力待ちは最大50msで戻る。
// 同じコンソールの別読取は行わず、サロゲート・リピート・非文字イベントも区別する。
func (in *windowsPasswordInput) next() ([]byte, error) {
	if in.record.repeat == 0 {
		ready, err := windows.WaitForSingleObject(in.handle, 50)
		if err != nil {
			return nil, err
		}
		if ready == uint32(windows.WAIT_TIMEOUT) {
			return nil, nil
		}
		if ready != windows.WAIT_OBJECT_0 {
			return nil, errors.New("コンソールの入力待機に失敗しました")
		}

		var count uint32
		value, _, callErr := passwordReadConsoleInput.Call(uintptr(in.handle), uintptr(unsafe.Pointer(&in.record)), 1, uintptr(unsafe.Pointer(&count)))
		if value == 0 {
			return nil, callErr
		}
		if count != 1 || in.record.eventType != 1 || in.record.keyDown == 0 || in.record.character == 0 || in.record.repeat == 0 {
			in.record.repeat = 0
			return nil, nil
		}
	}

	in.record.repeat--
	return in.character(rune(in.record.character))
}

// characterはUTF-16キーをUTF-8へ変換し、Enter・削除・入力終了を共通処理へ渡す。
// 不正なサロゲートを黙って別のパスワードへ置換せず、UTF-8の上限も共通読取側で検証する。
func (in *windowsPasswordInput) character(character rune) ([]byte, error) {
	if character == '\b' && in.high != 0 {
		in.high = 0
		return nil, nil
	}
	if character == '\r' {
		character = '\n'
	}
	if character == 26 {
		if in.high != 0 {
			return nil, errors.New("パスワード入力に未完のUTF-16文字が含まれています")
		}
		return nil, io.EOF
	}

	if character >= 0xd800 && character <= 0xdbff && in.high == 0 {
		in.high = character
		return nil, nil
	}
	if in.high != 0 {
		character = utf16.DecodeRune(in.high, character)
		in.high = 0
		if character == utf8.RuneError {
			return nil, errors.New("パスワード入力に不正なUTF-16文字が含まれています")
		}
	} else if utf16.IsSurrogate(character) {
		return nil, errors.New("パスワード入力に不正なUTF-16文字が含まれています")
	}

	return utf8.AppendRune(in.buffer[:0], character), nil
}

// discardは中断したパスワードの未処理キーを捨て、シェルや次の入力へ渡さない。
func (in *windowsPasswordInput) discard() error { return windows.FlushConsoleInputBuffer(in.handle) }

// restoreは入力の途中状態を消去し、取得時のコンソールモードへ戻す。
func (in *windowsPasswordInput) restore() error {
	in.record = passwordKeyRecord{}
	in.high = 0
	clear(in.buffer[:])
	return windows.SetConsoleMode(in.handle, in.original)
}
