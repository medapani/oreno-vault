//go:build windows

package vault

import (
	"os"

	"oreno-vault/internal/platformfs"
)

// openStorageFileは保持済み保存先ハンドルを基点にファイルを開き、
// 再解析ポイント・種別・単一リンクと所有者・DACLを検証する。
// POSIXモード引数の代わりにWindowsのACLで秘密情報のアクセス制限を確認する。
func openStorageFile(root *os.Root, name string, flags int, _ os.FileMode) (*os.File, error) {
	return platformfs.OpenRootFile(root, name, flags, true)
}
