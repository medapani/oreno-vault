//go:build !darwin && !linux && !windows

package cli

import (
	"errors"
	"os"
)

// openRegularFileは未対応OSでは通常入力の安全なオープンを提供せず、エラーを返す。
func openRegularFile(string) (*os.File, error) {
	return nil, errors.New("対応OSはmacOSとLinuxです")
}

// openPrivateFileは未対応OSでは秘密ファイルの保護条件を省略して開かず、エラーを返す。
func openPrivateFile(string) (*os.File, error) {
	return nil, errors.New("対応OSはmacOSとLinuxです")
}

// openArchiveFileは未対応OSでは登録元ファイルの安全性を保証できないため、アーカイブ入力を開かない。
func openArchiveFile(*os.Root, string) (*os.File, error) {
	return nil, errors.New("対応OSはmacOSとLinuxです")
}

// validateExtractionParentは未対応OSでは展開先の安全性を保証できないため、検証成功とせずエラーを返す。
func validateExtractionParent(*os.Root) error {
	return errors.New("対応OSはmacOSとLinuxです")
}
