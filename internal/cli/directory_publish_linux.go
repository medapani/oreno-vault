//go:build linux

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameDirectoryExclusiveは固定済み親ハンドル内でRENAME_NOREPLACEを使って一時ディレクトリを公開する。
// 既存出力を置換せず、未対応ファイルシステムでは安全でないrenameへ代替せず失敗させる。
func renameDirectoryExclusive(parent *os.Root, source, destination string) error {
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	// 対応しないファイルシステムでは失敗させ、安全でないrenameへ代替しない。
	return unix.Renameat2(int(directory.Fd()), source, int(directory.Fd()), destination, unix.RENAME_NOREPLACE)
}
