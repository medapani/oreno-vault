//go:build !darwin && !linux && !windows

package vault

import (
	"errors"
	"os"
)

// acquireLockは未対応OSでは安全な排他制御を提供できないため、保護を省略して続行せずエラーを返す。
func acquireLock(*os.Root) (*os.File, error) {
	return nil, errors.New("対応OSはmacOSとLinuxです")
}
