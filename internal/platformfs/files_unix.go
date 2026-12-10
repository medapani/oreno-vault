//go:build !windows

// Package platformfsは、秘密情報の作成権限とディレクトリ同期のOS差を扱う。
package platformfs

import (
	"errors"
	"os"
)

// MkdirAllPrivateは不足するディレクトリを0700で再帰作成する。既存ディレクトリの権限は変更しないため、
// 利用時には別途検証が必要になる。
func MkdirAllPrivate(path string) error { return os.MkdirAll(path, 0700) }

// MkdirPrivateは保持した保存先を基点に、0700の子ディレクトリを新規作成する。
func MkdirPrivate(root *os.Root, name string) error { return root.Mkdir(name, 0700) }

// CreatePrivateは0600の出力を排他的に新規作成し、既存ファイルを上書きしない。
// 親ディレクトリの信頼性や保存先の分離は呼び出し側で確認する。
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// ValidatePrivateDirectoryは開いたハンドルがディレクトリで、グループ・他ユーザーのアクセス権がないか確認する。
// この共通処理では所有者や拡張ACLの検証は行わない。
func ValidatePrivateDirectory(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}

	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("秘密情報フォルダは権限0700の通常ディレクトリにしてください")
	}

	return nil
}

// SyncDirectoryは開いたディレクトリを同期して、名前の追加・削除・置換の永続化を要求する。
func SyncDirectory(file *os.File) error { return file.Sync() }

// RestoreDirectoryModeはtarに保存した通常のディレクトリ権限を復元する。
func RestoreDirectoryMode(file *os.File, mode os.FileMode) error { return file.Chmod(mode) }
