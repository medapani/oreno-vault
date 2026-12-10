package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Resetは排他を保持して削除対象を検証し、DBを閉じて通常データ・ゴミ箱・一時索引を一定件数ずつ削除する。
// この段階では保存先とロックを保持し、CLIが鍵の削除後にRemoveResetLockと空フォルダの削除を行う。
// 途中失敗では一部削除済みの場合があり、
// 物理消去は保証しない。
func (s *Store) Reset() error {
	s.resetComplete = false
	if err := s.ValidateReset(); err != nil {
		return err
	}

	if s.db != nil {
		if err := s.db.Close(); err != nil {
			return err
		}

		s.db = nil
	}

	if err := s.walkResetFiles(func(name string) error { return s.root.Remove(name) }); err != nil {
		//nolint:staticcheck // ST1005: 日本語文中の一般名詞Vaultの表記を維持する。
		return fmt.Errorf("Vaultの削除に失敗しました（一部は削除済みの可能性があります）: %w", err)
	}

	clear(s.state.RootKey)
	clear(s.names)
	s.state = manifest{Settings: DefaultSettings()}
	if err := s.syncDirectory("."); err != nil {
		//nolint:staticcheck // ST1005: 日本語文中の一般名詞Vaultの表記を維持する。
		return fmt.Errorf("Vaultの削除後の同期に失敗しました: %w", err)
	}

	s.resetComplete = true
	return nil
}

// validateLockFileは保持する排他ハンドルと現在のロック名が同じ実体か確認する。
// ロック取得直前にbalseが旧ファイルを削除した場合、旧実体での操作を拒否して新ロックとの並立を防ぐ。
func (s *Store) validateLockFile() error {
	held, err := s.lockFile.Stat()
	if err != nil {
		return err
	}

	current, err := s.root.Lstat(lockName)
	if err != nil {
		return err
	}

	if !current.Mode().IsRegular() || !os.SameFile(held, current) {
		return errors.New("排他ロックの実体が変更されたため、操作を中止しました")
	}

	return nil
}

// RemoveResetLockはデータと鍵の削除が成功した後、排他を保持したまま最後にロック名を削除する。
// 呼び出し後はClose以外のStore操作を行わない。新規操作は新しいロックを使い、旧ハンドルの取得者は
// validateLockFileで拒否されるため、データ削除中のロック並立を避けられる。通常終了では呼び出さない。
func (s *Store) RemoveResetLock() error {
	if !s.resetComplete || s.db != nil {
		return errors.New("データの削除が完了していないためロックを削除できません")
	}

	if err := s.validateLockFile(); err != nil {
		return err
	}

	if err := s.root.Remove(lockName); err != nil {
		return err
	}

	return s.syncDirectory(".")
}

// ValidateResetは初期化解除の対象を削除せず走査し、未知の本文名やリンク・特殊ファイルを事前に拒否する。
// 認証や索引の復号を必要としないため、破損したVaultにも利用できる。
func (s *Store) ValidateReset() error { return s.walkResetFiles(func(string) error { return nil }) }

// walkResetFilesは保存先直下を256件ずつ調べ、索引・形式に一致する一時ファイル・本文ディレクトリだけを訪問する。
// 本文ディレクトリでは配下の本文を先に訪問し、最後にそのディレクトリを訪問する。
// 無関係なファイルと排他用ファイルは対象にしない。
func (s *Store) walkResetFiles(visit func(string) error) error {
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()

	for {
		entries, readErr := dir.ReadDir(256)

		for _, entry := range entries {
			name := entry.Name()
			if name == objectsName {
				if err := s.walkObjectsForReset(visit); err != nil {
					return err
				}

				if err := visit(name); err != nil {
					return err
				}

				continue
			}

			if name != dataName && !isTemporaryFile(name) {
				continue
			}

			info, err := s.root.Lstat(name)
			if err != nil {
				return err
			}

			if !info.Mode().IsRegular() {
				return fmt.Errorf("削除対象 %q は通常ファイルではありません", name)
			}

			if err := visit(name); err != nil {
				return err
			}
		}

		if errors.Is(readErr, io.EOF) {
			return nil
		}

		if readErr != nil {
			return readErr
		}
	}
}

// walkObjectsForResetは非公開の本文ディレクトリを256件ずつ走査し、検証済みIDの通常ファイルだけを訪問する。
// 未知の名前・リンク・特殊ファイルがある場合は、意図しない削除を避けるため中止する。
func (s *Store) walkObjectsForReset(visit func(string) error) error {
	if err := s.checkObjects(); err != nil {
		return err
	}

	dir, err := s.root.Open(objectsName)
	if err != nil {
		return err
	}
	defer dir.Close()

	for {
		entries, readErr := dir.ReadDir(256)

		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".enc") || !validObjectID(strings.TrimSuffix(name, ".enc")) {
				return fmt.Errorf("暗号化本文フォルダに不明なファイル %q があるため削除しません", name)
			}

			path := objectsName + "/" + name
			info, err := s.root.Lstat(path)
			if err != nil {
				return err
			}

			if !info.Mode().IsRegular() {
				return fmt.Errorf("削除対象 %q は通常ファイルではありません", path)
			}

			if err := visit(path); err != nil {
				return err
			}
		}

		if errors.Is(readErr, io.EOF) {
			return nil
		}

		if readErr != nil {
			return readErr
		}
	}
}

// isTemporaryFileは削除可能な一時索引名が固定の接頭辞・128ビットID・拡張子の組み合わせに一致するか判定する。
func isTemporaryFile(name string) bool {
	return strings.HasPrefix(name, ".ovault-") && strings.HasSuffix(name, ".tmp") && validObjectID(strings.TrimSuffix(strings.TrimPrefix(name, ".ovault-"), ".tmp"))
}
