//go:build darwin || linux

package vault

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openStorageFileはos.Root配下で末端リンクを追跡せず非ブロッキングでファイルを開き、
// ハンドルの種別・所有者・権限・リンク数を検証する。FIFOでの停止や秘密ファイルへのリンク経由のアクセスを拒否する。
func openStorageFile(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	// FIFOでの待機やリンクを介した別ファイルへのアクセスを防ぐ。
	f, err := root.OpenFile(name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}

	var stat unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &stat); err != nil {
		f.Close()
		return nil, err
	}

	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0077 != 0 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) {
		f.Close()
		return nil, errors.New("Vaultファイルは自分が所有する権限0600の通常ファイルにしてください（リンク不可）")
	}

	return f, nil
}
