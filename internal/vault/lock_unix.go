//go:build darwin || linux

package vault

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// acquireLockはリンクを追跡せずロックファイルを開き、所有者・権限・単一リンクを確認して非待機の排他flockを取得する。
// ファイル自体は残し、ハンドル終了やプロセス終了によるOSのロック解放を利用する。
func acquireLock(root *os.Root) (*os.File, error) {
	// リンクの追跡とFIFOによる待機を避け、固定したファイルをロックする。
	f, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}

	if err := validateLockFile(f); err != nil {
		f.Close()
		return nil, err
	}

	// ファイル記述子を閉じた時やプロセス終了時に、OSがロックを解放する。
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, errors.New("別のプロセスがこの保存フォルダのVaultを操作中です。処理が終了してから再実行してください")
		}

		return nil, err
	}

	return f, nil
}

// validateLockFileは取得済みハンドルの実体が自分所有の通常ファイルで、他ユーザー向け権限がなくリンク数が1か確認する。
// パス名の検証だけでリンク先を信用しない。
func validateLockFile(f *os.File) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &stat); err != nil {
		return err
	}

	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0077 != 0 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) {
		return errors.New("ロックファイルは自分が所有する権限0600の通常ファイルにしてください（リンク不可）")
	}

	return nil
}
