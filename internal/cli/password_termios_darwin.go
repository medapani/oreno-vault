//go:build darwin

package cli

import "golang.org/x/sys/unix"

const (
	passwordGetTermios = unix.TIOCGETA
	passwordSetTermios = unix.TIOCSETA
)

// flushPasswordInputはmacOSのTIOCFLUSHへ入力側の破棄を指示し、出力の排出待ちではブロックしない。
func flushPasswordInput(fd int) error {
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH)
}
