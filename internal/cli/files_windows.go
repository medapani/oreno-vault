//go:build windows

package cli

import (
	"os"
	"path/filepath"

	"oreno-vault/internal/platformfs"
)

// openRegularFileは通常ファイルとしての種別・再解析ポイントを検証して入力を開く。秘密情報専用のACL制約は要求しない。
func openRegularFile(path string) (*os.File, error) { return openWindowsFile(path, false) }

// openPrivateFileは入力を再解析ポイントを追跡せず開き、秘密情報向けの所有者・ACL・単一リンクの条件を検証する。
func openPrivateFile(path string) (*os.File, error) { return openWindowsFile(path, true) }

// openWindowsFileは親ディレクトリをハンドルで固定し、末端ファイルをplatformfsの相対オープンと種別検証を通して開く。
// private指定では秘密情報向けACLとリンク数も確認する。
func openWindowsFile(path string, private bool) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()

	return platformfs.OpenRootFile(root, filepath.Base(path), os.O_RDONLY, private)
}

// openArchiveFileは保持済みの登録元を基点に再解析ポイントを拒否して通常ファイルを開き、tarへの入力に使う。
func openArchiveFile(root *os.Root, name string) (*os.File, error) {
	return platformfs.OpenRootFile(root, name, os.O_RDONLY, false)
}

// validateExtractionParentは展開先の親ハンドルの所有者とACLを検証し、
// 信頼主体以外が名前の追加・削除・置換や権限変更をできる場所を拒否する。読み取りだけの公開は許可する。
func validateExtractionParent(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()

	return platformfs.ValidateACL(file, false)
}
