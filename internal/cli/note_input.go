package cli

import (
	"io"
	"os"

	"golang.org/x/term"
)

// isTerminalInputは本文の入力元だけを調べ、リダイレクト時に対話画面を開かないようにする。
func isTerminalInput(in io.Reader) bool {
	file, ok := in.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}
