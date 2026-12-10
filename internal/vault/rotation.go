package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// passwordMatchesは現在の管理情報を指定の秘密で認証復号し、同じパスワードを再利用できるか判定する。
// 復号した管理情報は使わず消去し、認証失敗は一致しないものとして扱う。
func (s *Store) passwordMatches(password, key []byte) (bool, error) {
	matches := false
	err := s.db.View(func(tx *bolt.Tx) error {
		plain, err := decrypt(tx.Bucket(stateBucket).Get(stateKey), password, key)
		clear(plain)
		matches = err == nil
		return nil
	})
	return matches, err
}

// rotateIndexは新しいルート鍵で通常索引とゴミ箱を一定件数ずつ再暗号化し、新しいパスワードで管理情報を包み直す。
// 本文は書き換えず、一時DBの保存完了後に索引を置換する。公開後の失敗を区別して報告し、
// 過去の暗号文の物理消去は保証しない。
func (s *Store) rotateIndex(settings Settings, password, key []byte) (result error) {
	next := s.state
	next.Settings = settings
	next.RootKey = make([]byte, KeySize)
	rand.Read(next.RootKey)
	defer clear(next.RootKey)

	return s.rewriteIndex(next, password, key)
}

// buildListIndexesは追加索引がない既存DBから、本文を読まずに一時DBへ並び順を構築する。
// 元のルート鍵を維持し、全件構築・検証が成功するまでは元DBを置き換えない。
func (s *Store) buildListIndexes(password, key []byte) error {
	next := s.state
	next.RootKey = bytes.Clone(s.state.RootKey)
	defer clear(next.RootKey)

	return s.rewriteIndex(next, password, key)
}

// rewriteIndexは通常索引・ゴミ箱・並び順を一定件数ごとに別DBへ構築し、検証後に公開する。
// 失敗時の未公開DBを片付け、公開後の同期・再読込エラーは更新済みであることを区別して返す。
func (s *Store) rewriteIndex(next manifest, password, key []byte) (result error) {
	if s.state.ListVersion == listIndexVersion {
		if err := s.verifyListIndexes(); err != nil {
			return err
		}
	}

	next.ListVersion = listIndexVersion
	next.ListRoots = [2][]byte{}

	records, names, err := indexKeys(next.RootKey)
	if err != nil {
		return err
	}
	defer clear(names)

	encoder := &Store{records: records, names: names, state: next}
	name := ".ovault-" + randomID() + ".tmp"
	fresh, err := s.openDB(name, true)
	if err != nil {
		return err
	}
	defer func() {
		if fresh != nil {
			result = errors.Join(result, fresh.Close())
		}

		result = errors.Join(result, removeTemporaryFile(s.root, name))
	}()

	if err := fresh.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucket(stateBucket); err != nil {
			return err
		}

		for _, name := range [][]byte{entryBucket, trashBucket, nameOrderBucket, updatedOrderBucket} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		return err
	}

	if err := s.copyIndex(fresh, encoder); err != nil {
		return fmt.Errorf("一覧索引を構築できません: %w", err)
	}

	if err := s.copyTrashIndex(fresh, encoder); err != nil {
		return err
	}

	encoder.db = fresh
	if err := encoder.verifyListIndexes(); err != nil {
		return fmt.Errorf("構築した一覧索引を検証できません: %w", err)
	}

	next.ListRoots = encoder.state.ListRoots
	plain, err := json.Marshal(next)
	if err != nil {
		return err
	}
	defer clear(plain)

	sealed, err := encrypt(plain, password, key)
	if err != nil {
		return err
	}

	if err := fresh.Update(func(tx *bolt.Tx) error { return tx.Bucket(stateBucket).Put(stateKey, sealed) }); err != nil {
		return err
	}

	if err := fresh.Close(); err != nil {
		return err
	}

	fresh = nil
	if err := s.db.Close(); err != nil {
		return err
	}

	s.db = nil
	if err := s.root.Rename(name, dataName); err != nil {
		return err
	}

	if err := s.syncDirectory("."); err != nil {
		return fmt.Errorf("索引更新済みですが索引のディレクトリ同期に失敗しました: %w", err)
	}

	if err := s.Unlock(password, key); err != nil {
		return fmt.Errorf("索引更新済みですが索引の再読み込みに失敗しました: %w", err)
	}

	return nil
}

// copyIndexは元索引を1件ずつ認証復号し、新しい鍵で最大1024件ごとのトランザクションへ書き込む。
// 本文鍵は再暗号化直後に消去し、元の管理情報と件数・容量が一致することを確認してコピー欠落を防ぐ。
func (s *Store) copyIndex(fresh *bolt.DB, encoder *Store) error {
	return s.db.View(func(tx *bolt.Tx) error {
		cursor := tx.Bucket(entryBucket).Cursor()
		k, v := cursor.First()
		count := 0
		var total int64

		for k != nil {
			// 巨大な一括トランザクションを避け、更新用メモリも一定件数に制限する。
			if err := fresh.Update(func(writeTx *bolt.Tx) error {
				bucket := writeTx.Bucket(entryBucket)

				for batch := 0; batch < 1024 && k != nil; batch++ {
					if v == nil {
						return errors.New("Vaultの索引が不正です")
					}

					entry, err := s.decodeEntry(k, v)
					if err != nil {
						return err
					}

					encoded, err := encoder.encodeEntry(entry)
					clear(entry.Key)
					if err != nil {
						return err
					}

					count++
					total += entry.Size
					if count > s.state.Count || total > s.state.Total {
						return errors.New("Vaultの件数・容量が一致しません")
					}

					if err := encoder.addListEntry(writeTx, &encoder.state, entry, nil); err != nil {
						return fmt.Errorf("一覧索引に追加できません（処理済み%d件）: %w", count, err)
					}

					if err := bucket.Put(encoder.digest(entry.Name), encoded); err != nil {
						return err
					}

					k, v = cursor.Next()
				}

				return nil
			}); err != nil {
				return err
			}
		}

		if count != s.state.Count || total != s.state.Total {
			return errors.New("Vaultの件数・容量が一致しません")
		}

		return nil
	})
}

// copyTrashIndexは削除中の印を含むゴミ箱情報を新しい索引鍵へ再暗号化し、
// 暗号化済みの値だけを最大1024件ずつ保持して書き込む。元索引の全件検証に失敗した場合は置換を行わず、本文も読まない。
func (s *Store) copyTrashIndex(fresh *bolt.DB, encoder *Store) error {
	type encodedRecord struct {
		key, value []byte
	}

	batch := make([]encodedRecord, 0, 1024)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}

		err := fresh.Update(func(tx *bolt.Tx) error {
			for _, record := range batch {
				if err := tx.Bucket(trashBucket).Put(record.key, record.value); err != nil {
					return err
				}
			}

			return nil
		})
		clear(batch)
		batch = batch[:0]
		return err
	}

	if err := s.ForEachTrash(func(record TrashRecord) error {
		value, err := encoder.encodeTrash(record)
		if err != nil {
			return err
		}

		batch = append(batch, encodedRecord{key: encoder.trashDigest(record.ID), value: value})
		if len(batch) == cap(batch) {
			return flush()
		}

		return nil
	}); err != nil {
		return err
	}

	return flush()
}
