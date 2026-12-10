package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"oreno-vault/internal/vault"
)

// copyVaultは保存先の内側への複製を拒否し、検証済みの暗号化スナップショットだけを排他的に公開する。
func copyVault(s *vault.Store, source string, cmd command, out io.Writer) error {
	destination := filepath.Clean(cmd.args[0])
	if err := validateSnapshotDestination(source, destination); err != nil {
		return err
	}

	if err := publishDirectory(destination, ".ovault-copy-", s.CopySnapshot, nil); err != nil {
		return err
	}

	action := "暗号化バックアップを作成しました"
	if cmd.name == "restore" {
		action = "Vaultを復元しました"
	}
	_, err := fmt.Fprintf(out, "%s: %q\n", action, destination)
	return err
}

// validateSnapshotDestinationは実体を比較し、大文字・小文字やリンク経由で元のVault内を指定しても拒否する。
// 排他的な公開処理と同じく、作成先の親は既存のフォルダを前提とする。
func validateSnapshotDestination(source, destination string) error {
	original, err := os.Stat(source)
	if err != nil {
		return err
	}

	parent, err := filepath.Abs(filepath.Dir(destination))
	if err != nil {
		return err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("バックアップ・復元先の親フォルダを確認できません: %w", err)
	}

	for {
		info, err := os.Stat(parent)
		if err != nil {
			return err
		}
		if os.SameFile(original, info) {
			return errors.New("バックアップ・復元先は元のVaultフォルダの外に指定してください")
		}

		next := filepath.Dir(parent)
		if next == parent {
			return nil
		}
		parent = next
	}
}

// verifyVaultは本文の検査範囲と成功した件数を表示する。失敗した検査の途中結果は成功として報告しない。
func verifyVault(s *vault.Store, full bool, out io.Writer) error {
	result, err := s.Verify(full)
	if err != nil {
		return err
	}

	scope := "索引・本文の存在とサイズ"
	if full {
		scope = "索引・全本文の認証"
	}
	_, err = fmt.Fprintf(out, "検証に成功しました（%s、通常 %d 件、ゴミ箱 %d 件）。\n", scope, result.Entries, result.Trash)
	return err
}
