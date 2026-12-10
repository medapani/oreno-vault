package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoteInputRecognizesRedirectedInputは文字列・ファイル・パイプを端末入力と区別し、
// リダイレクトされた本文で対話編集を始めないことを確認する。
func TestNoteInputRecognizesRedirectedInput(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "input.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	defer writer.Close()

	for _, in := range []io.Reader{strings.NewReader("本文"), file, pipe} {
		if isTerminalInput(in) {
			t.Fatal("リダイレクトやパイプ入力を端末として扱いました")
		}
	}
}
