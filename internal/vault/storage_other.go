//go:build !darwin && !linux && !windows

package vault

import (
	"errors"
	"os"
)

// openStorageFileは未対応OSでは安全な保存ファイルの検証を提供できないため、ファイルを開かずエラーを返す。
func openStorageFile(*os.Root, string, int, os.FileMode) (*os.File, error) {
	return nil, errors.New("対応OSはmacOSとLinuxです")
}
