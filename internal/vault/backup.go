package vault

import (
	"errors"
	"fmt"
	"io"
	"os"

	bolt "go.etcd.io/bbolt"

	"oreno-vault/internal/platformfs"
)

// VerifyResultは認証済み索引と本文が一致した通常登録・ゴミ箱の件数を保持する。
type VerifyResult struct {
	Entries int
	Trash   int
}

// Verifyは管理情報、通常索引、両方の並び順索引、ゴミ箱と参照先本文を検証する。
// fullでは各本文を認証復号し、平文をファイルへ出さず破棄する。未参照ファイルや過去への巻き戻しは検査しない。
func (s *Store) Verify(full bool) (VerifyResult, error) {
	return s.visitBackupEntries(func(entry Entry) error {
		body, err := s.openBackupObject(entry)
		if err != nil {
			return err
		}

		if full {
			err = readObject(body, io.Discard, entry.Key, entry.Object, entry.Size)
		}
		return errors.Join(err, body.Close())
	})
}

// CopySnapshotは認証済みVaultの排他を維持しながら、非公開の空の作業先へ現行索引と参照済み暗号化本文を保存する。
// 本文はコピーした暗号文と同じ入力をチャンクごとに認証する。秘密ファイル・ロック・未参照本文はコピーしない。
// 失敗時に残った作業先の削除と、同期後の公開は呼び出し側が担当する。
func (s *Store) CopySnapshot(destination *os.Root) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	if err := platformfs.MkdirPrivate(destination, objectsName); err != nil {
		return err
	}

	if _, err := s.visitBackupEntries(func(entry Entry) error {
		return s.copyBackupObject(destination, entry)
	}); err != nil {
		return err
	}

	objects, err := destination.Open(objectsName)
	if err != nil {
		return err
	}
	if err := errors.Join(platformfs.SyncDirectory(objects), objects.Close()); err != nil {
		return err
	}

	return writeSnapshotFile(destination, dataName, func(out io.Writer) error {
		return s.db.View(func(tx *bolt.Tx) error {
			_, err := tx.WriteTo(out)
			return err
		})
	})
}

// visitBackupEntriesは認証済みの通常・ゴミ箱索引を順に検査し、本文鍵を保持する期間を各コールバック内に限定する。
// 完全削除の途中で中断されたゴミ箱履歴は、バックアップ可能な状態と区別して報告する。
func (s *Store) visitBackupEntries(visit func(Entry) error) (VerifyResult, error) {
	var result VerifyResult
	if s.db == nil {
		return result, errors.New("Vaultの認証が必要です")
	}

	if err := s.checkObjects(); err != nil {
		if !errors.Is(err, os.ErrNotExist) || s.state.Count != 0 || s.state.TrashCount != 0 {
			return result, err
		}
		// 初期化直後は本文を登録するまで本文フォルダを作らない。
	}
	if err := s.verifyListIndexes(); err != nil {
		return result, err
	}

	if err := s.ForEach(func(entry Entry) error {
		if err := visit(entry); err != nil {
			return fmt.Errorf("登録 %q の暗号化本文: %w", entry.Name, err)
		}
		result.Entries++
		return nil
	}); err != nil {
		return result, err
	}

	err := s.ForEachTrash(func(record TrashRecord) error {
		if record.Purging {
			return fmt.Errorf("ゴミ箱の登録 %q は完全削除の途中です。trash emptyを再実行してください", record.Entry.Name)
		}
		if err := visit(record.Entry); err != nil {
			return fmt.Errorf("ゴミ箱の登録 %q の暗号化本文: %w", record.Entry.Name, err)
		}
		result.Trash++
		return nil
	})
	return result, err
}

// openBackupObjectは通常の保管ファイルと同じリンク・所有者・権限の検査を適用し、暗号化本文の保存サイズを照合する。
func (s *Store) openBackupObject(entry Entry) (*os.File, error) {
	body, err := openStorageFile(s.root, objectPath(entry.Object), os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}

	info, err := body.Stat()
	if err != nil {
		return nil, errors.Join(err, body.Close())
	}
	if info.Size() != objectFileSize(entry.Size) {
		return nil, errors.Join(errors.New("暗号化本文のファイルサイズが登録情報と一致しません"), body.Close())
	}
	return body, nil
}

// copyBackupObjectは認証対象と同じ暗号文を作業先に書く。認証が失敗した場合、作業先を公開してはならない。
func (s *Store) copyBackupObject(destination *os.Root, entry Entry) error {
	body, err := s.openBackupObject(entry)
	if err != nil {
		return err
	}

	copyErr := writeSnapshotFile(destination, objectPath(entry.Object), func(out io.Writer) error {
		return readObject(io.TeeReader(body, out), io.Discard, entry.Key, entry.Object, entry.Size)
	})
	return errors.Join(copyErr, body.Close())
}

// writeSnapshotFileは作業先の固定済み親ハンドル内に秘密ファイルを排他的に作り、書き込みに成功したファイルを同期する。
func writeSnapshotFile(destination *os.Root, name string, write func(io.Writer) error) error {
	f, err := openStorageFile(destination, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}
