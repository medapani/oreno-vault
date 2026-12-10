package vault

import (
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// Renameは通常登録の名前だけを変更し、更新日時・本文・本文鍵・種類・使用量とゴミ箱の履歴は維持する。
// 変更先の重複確認、名前に結び付く認証暗号文、両方の並び順索引、manifestを同じトランザクションで更新する。
// 本文は開かず、保存エラーがコミット後に起きた可能性がある場合は利用者へ区別して伝える。
func (s *Store) Rename(oldName, newName string) error {
	for _, name := range []string{oldName, newName} {
		if err := ValidateName(name); err != nil {
			return err
		}
	}

	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	if oldName == newName {
		entry, err := s.Entry(oldName)
		clear(entry.Key)
		return err
	}

	next := s.state
	prepared := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.renameEntry(tx, &next, oldName, newName); err != nil {
			return err
		}

		prepared = true
		return nil
	})
	if err != nil {
		if prepared {
			return fmt.Errorf("名前変更の保存に失敗しました（変更済みの可能性があります）: %w", err)
		}

		return err
	}

	s.state = next
	return nil
}

// renameEntryは旧登録の認証と変更先の空きを確認してから、登録名を差し替える。
// 旧Entryを参照する木の除去を先に済ませ、新名をAADとする暗号文を保存してから両索引へ追加する。
// コールバック途中の失敗では全変更が戻り、復号した本文鍵は復帰時に消去する。
func (s *Store) renameEntry(tx *bolt.Tx, next *manifest, oldName, newName string) error {
	bucket := tx.Bucket(entryBucket)
	oldKey, newKey := s.digest(oldName), s.digest(newName)
	value := bucket.Get(oldKey)
	if value == nil {
		return ErrEntryNotFound
	}

	entry, err := s.decodeEntry(oldKey, value)
	if err != nil {
		return err
	}
	defer clear(entry.Key)

	if bucket.Get(newKey) != nil {
		return errors.New("変更先と同名の登録があります")
	}

	if err := s.removeListEntry(tx, next, entry); err != nil {
		return err
	}

	entry.Name = newName
	encoded, err := s.encodeEntry(entry)
	if err != nil {
		return err
	}

	if err := bucket.Delete(oldKey); err != nil {
		return err
	}

	if err := bucket.Put(newKey, encoded); err != nil {
		return err
	}

	if err := s.addListEntry(tx, next, entry, nil); err != nil {
		return err
	}

	sealed, err := s.sealState(*next)
	if err != nil {
		return err
	}

	return tx.Bucket(stateBucket).Put(stateKey, sealed)
}
