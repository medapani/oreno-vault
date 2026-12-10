//go:build windows

package vault

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"oreno-vault/internal/platformfs"
)

// acquireLockは再解析ポイント・リンク・ACLを検証してロックファイルを開き、先頭1バイトに非待機の排他ロックを取得する。
// 操作中なら直ちに失敗し、ハンドル終了や異常終了ではOSが解放する。
func acquireLock(root *os.Root) (*os.File, error) {
	file, err := platformfs.OpenRootFile(root, lockName, os.O_RDWR|os.O_CREATE, true)
	if err != nil {
		return nil, err
	}

	// 非待機のバイト範囲ロックは、ハンドルを閉じた時と異常終了時にOSが解放する。
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		file.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errors.New("別のプロセスがこの保存フォルダのVaultを操作中です。処理が終了してから再実行してください")
		}

		return nil, err
	}

	return file, nil
}
