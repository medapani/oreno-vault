//go:build !windows

package cli

import "os"

// openTerminalは標準入力のリダイレクトと独立した/dev/ttyを開き、設定や秘密の端末入力に使う。
func openTerminal() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }
