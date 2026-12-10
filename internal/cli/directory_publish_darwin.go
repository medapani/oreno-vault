//go:build darwin

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameDirectoryExclusiveは固定済み親ハンドル内の一時ディレクトリをRENAME_EXCLで公開する。
// 直前に同名の出力が作られても空ディレクトリを含めて置換せず、既存出力の保護をOSの原子的操作へ委ねる。
func renameDirectoryExclusive(parent *os.Root, source, destination string) error {
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	// 直前に出力先が作られても、空ディレクトリを含めて上書きしない。
	return unix.RenameatxNp(int(directory.Fd()), source, int(directory.Fd()), destination, unix.RENAME_EXCL)
}
