//go:build windows

package cli

import (
	"os"

	"oreno-vault/internal/platformfs"
)

// renameDirectoryExclusiveは保持済み親ハンドルを基点に、Windowsの置換禁止renameで一時ディレクトリを公開する。
// 出力先の存在確認後に発生する競合でも既存名を上書きしない。
func renameDirectoryExclusive(parent *os.Root, source, destination string) error {
	return platformfs.RenameDirectoryExclusive(parent, source, destination)
}
