//go:build darwin || linux

package cli

import (
	"errors"
	"io"
	"math"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// unixPasswordInputはcanonical入力を維持し、ECHO・ECHONLだけを抑制して同期pollで読む。
// originalとflagsを保存し、設定途中の失敗でも呼び出し元が復元できるようにする。
type unixPasswordInput struct {
	fd       int
	original unix.Termios
	flags    int
	buffer   [128]byte
}

// passwordSignalsは終了要求と端末の中断を受け付ける。Ctrl+Zも秘密入力中は安全な中断として扱う。
// SIGSTOP・SIGKILLは捕捉できず、この保護の対象にできない。
func passwordSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGTSTP}
}

// newPasswordInputは元のtermiosとFDフラグを保持してから、非表示・改行入力・非待機読取を設定する。
// モード変更後に失敗した場合もinputを返し、上位の後片付けで必ず復元を試みる。
func newPasswordInput(descriptor uintptr) (passwordInput, error) {
	fd := int(descriptor)
	original, err := unix.IoctlGetTermios(fd, passwordGetTermios)
	if err != nil {
		return nil, err
	}

	flags, err := unix.FcntlInt(descriptor, unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}

	input := &unixPasswordInput{fd: fd, original: *original, flags: flags}
	hidden := *original
	hidden.Lflag &^= unix.ECHO | unix.ECHONL
	hidden.Lflag |= unix.ICANON | unix.ISIG
	hidden.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, passwordSetTermios, &hidden); err != nil {
		return input, err
	}

	_, err = unix.FcntlInt(descriptor, unix.F_SETFL, flags|unix.O_NONBLOCK)
	return input, err
}

// nextは最大50msの待機後に戻り、シグナルの確認を継続可能にする。
// canonical入力のため改行の先を読み込まず、読取可能通知後の競合でも非待機FDでブロックしない。
func (in *unixPasswordInput) next() ([]byte, error) {
	if in.fd < 0 || in.fd > math.MaxInt32 {
		return nil, unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(in.fd), Events: unix.POLLIN}}
	if _, err := unix.Poll(fds, 50); err != nil && !errors.Is(err, unix.EINTR) {
		return nil, err
	}
	if fds[0].Revents == 0 {
		return nil, nil
	}

	n, err := unix.Read(in.fd, in.buffer[:])
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, io.EOF
	}

	return in.buffer[:n], nil
}

// discardは中断・失敗時の未処理入力を破棄し、部分パスワードが次のシェル入力へ残るのを防ぐ。
func (in *unixPasswordInput) discard() error { return flushPasswordInput(in.fd) }

// restoreは端末設定とFDフラグの両方を復元し、片方の失敗でももう片方の復元を試みる。
func (in *unixPasswordInput) restore() error {
	clear(in.buffer[:])
	modeErr := unix.IoctlSetTermios(in.fd, passwordSetTermios, &in.original)
	_, flagsErr := unix.FcntlInt(uintptr(in.fd), unix.F_SETFL, in.flags)
	return errors.Join(modeErr, flagsErr)
}
