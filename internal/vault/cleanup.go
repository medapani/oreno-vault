package vault

import (
	"errors"
	"fmt"
	"os"
)

// removeTemporaryFileは保持済みの保存先を基点に未確定の暗号化ファイルを片付け、失敗を呼び出し元へ返す。
// 明示的な削除や公開用renameの後に再度呼ばれる場合もあるため、不存在だけは正常な完了として扱う。
func removeTemporaryFile(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("未確定の暗号化ファイル%qを削除できません: %w", name, err)
	}

	return nil
}
