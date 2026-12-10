//go:build !darwin && !linux && !windows

package cli

import "golang.org/x/term"

// readTerminalPasswordは対応対象外のOSで従来の非表示入力を使う。中断時の復元はサポート対象OSで検証する。
func readTerminalPassword(fd uintptr, prompt func() error) ([]byte, error) {
	if err := prompt(); err != nil {
		return nil, err
	}

	return term.ReadPassword(int(fd))
}
