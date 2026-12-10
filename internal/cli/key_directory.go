package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"oreno-vault/internal/platformfs"
)

// resolveParentWithMissingは存在する祖先のリンクだけを解決し、未作成部分をその配下へ連結する。
func resolveParentWithMissing(path string) (string, error) {
	current, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	var missing []string

	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}

			return resolved, nil
		}

		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		// dangling symlinkを未作成のディレクトリと見なして、その先を作成しない。
		if _, statErr := os.Lstat(current); !errors.Is(statErr, os.ErrNotExist) {
			return "", err
		}

		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}

		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

// ensureKeyDirectoryはパスワードの要件を検証した後に呼び、新規の親だけを秘密情報向けの権限で作る。
func ensureKeyDirectory(vaultDirectory, keyPath string) (bool, error) {
	parent := filepath.Dir(keyPath)
	info, err := os.Stat(parent)
	created := errors.Is(err, os.ErrNotExist)
	if err != nil && !created {
		return false, err
	}

	if err == nil && !info.IsDir() {
		return false, fmt.Errorf("キーファイルの保存先 %q はディレクトリではありません", parent)
	}

	if created {
		if err := platformfs.MkdirAllPrivate(parent); err != nil {
			return false, err
		}
	}

	// 作成前の検証だけに頼らず、実在する親のリンクを解決して保存先の分離を再確認する。
	if err := requireOutside(vaultDirectory, keyPath); err != nil {
		return created, err
	}

	return created, nil
}

// reportInitializationは新規作成と既存鍵の再利用を区別し、利用者が鍵を見失わないよう保存先を伝える。
func reportInitialization(out io.Writer, keyPath string, directoryCreated, keyCreated bool) error {
	absolute, err := filepath.Abs(keyPath)
	if err != nil {
		return err
	}

	if directoryCreated {
		if _, err := fmt.Fprintf(out, "キーファイルの保存フォルダを作成しました: %q\n", filepath.Dir(absolute)); err != nil {
			return err
		}
	}

	label := "既存のキーファイルを使用しました"
	if keyCreated {
		label = "キーファイルを作成しました"
	}

	if _, err := fmt.Fprintf(out, "%s: %q\n", label, absolute); err != nil {
		return err
	}

	_, err = fmt.Fprintln(out, "Vaultを初期化しました。キーファイルを別の安全な場所にもバックアップしてください。")
	return err
}
