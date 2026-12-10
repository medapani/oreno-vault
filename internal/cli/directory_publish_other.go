//go:build !darwin && !linux && !windows

package cli

import (
	"errors"
	"os"
)

// renameDirectoryExclusiveは未対応OSでは既存出力を確実に保護する公開処理を提供できないため、
// 通常のrenameへ代替せずエラーを返す。
func renameDirectoryExclusive(*os.Root, string, string) error {
	return errors.New("対応OSはmacOSとLinuxです")
}
