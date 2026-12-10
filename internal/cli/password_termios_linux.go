//go:build linux

package cli

import "golang.org/x/sys/unix"

const (
	passwordGetTermios = unix.TCGETS
	passwordSetTermios = unix.TCSETS
)

// flushPasswordInputはLinuxのTCFLSHで未処理の入力だけを破棄する。
func flushPasswordInput(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
