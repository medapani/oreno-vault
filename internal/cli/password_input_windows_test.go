//go:build windows

package cli

import (
	"errors"
	"io"
	"testing"
	"unicode/utf16"
	"unsafe"
)

// TestPasswordConsoleCharactersはコンソールのUTF-16入力・削除・改行・EOFと不正な文字列の拒否を検証する。
func TestPasswordConsoleCharacters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []rune
		want  string
		fail  bool
		eof   bool
	}{
		{name: "unicode", input: []rune{'日', 0xd83d, 0xde00}, want: "日😀"},
		{name: "enter", input: []rune{'\r'}, want: "\n"},
		{name: "erase_high", input: []rune{0xd83d, '\b', 'a'}, want: "a"},
		{name: "backspace", input: []rune{'\b'}, want: "\b"},
		{name: "eof", input: []rune{26}, eof: true},
		{name: "unfinished_eof", input: []rune{'a', 0xd83d, 26}, want: "a", fail: true},
		{name: "low_only", input: []rune{0xde00}, fail: true},
		{name: "broken_pair", input: []rune{0xd83d, 'a'}, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var in windowsPasswordInput
			var got string
			var err error
			for _, character := range tc.input {
				var data []byte
				data, err = in.character(character)
				got += string(data)
				if err != nil {
					break
				}
			}
			if got != tc.want || (err != nil) != (tc.fail || tc.eof) || tc.eof && !errors.Is(err, io.EOF) {
				t.Fatalf("文字入力の変換結果が不正です: %q %v", got, err)
			}
		})
	}
}

// TestPasswordConsoleRepeatは保持済みキーのリピート処理とWin32の入力構造体のサイズを検証する。
func TestPasswordConsoleRepeat(t *testing.T) {
	if unsafe.Sizeof(passwordKeyRecord{}) != 20 {
		t.Fatal("INPUT_RECORDの配置が不正です")
	}
	in := windowsPasswordInput{record: passwordKeyRecord{repeat: 3, character: '日'}}
	for remaining := uint16(2); ; remaining-- {
		data, err := in.next()
		if err != nil || string(data) != "日" || in.record.repeat != remaining {
			t.Fatal("リピートの処理が不正です", err)
		}
		if remaining == 0 {
			break
		}
	}
	high, low := utf16.EncodeRune('😀')
	var surrogate windowsPasswordInput
	if _, err := surrogate.character(high); err != nil {
		t.Fatal(err)
	}
	if data, err := surrogate.character(low); err != nil || string(data) != "😀" {
		t.Fatal("補助文字が不正です", err)
	}
}
