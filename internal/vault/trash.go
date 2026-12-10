package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TrashRecordは元の登録情報と削除日時を認証して保持する。本文は移動・復号しない。
type TrashRecord struct {
	ID        string    `json:"id"`
	Entry     Entry     `json:"entry"`
	DeletedAt time.Time `json:"deleted_at"`
	Purging   bool      `json:"purging,omitempty"`
}

// validateEntryは通常データとゴミ箱に共通する名前・種類・容量・更新日時・本文ID・本文鍵長を検証する。
// 通常側の件数や容量には依存させず、ゴミ箱だけ残る状態でも登録形式を検証できるようにする。
func (s *Store) validateEntry(entry Entry) error {
	if err := ValidateName(entry.Name); err != nil {
		return err
	}

	if entry.Size < 0 || entry.Size > s.state.Settings.MaxItemSize || entry.Updated.IsZero() ||
		(entry.Kind != "note" && entry.Kind != "file" && entry.Kind != "directory") ||
		!validObjectID(entry.Object) || len(entry.Key) != KeySize {
		return errors.New("登録情報の形式が不正です")
	}

	return nil
}

// trashDigestは通常の登録名では使えないNULを含む接頭辞と本文IDをHMACへ渡し、ゴミ箱のキーとAADを通常索引から分離する。
// 名前ではなく本文IDで履歴を識別し、同名の削除履歴を上書きしない。
func (s *Store) trashDigest(id string) []byte {
	return s.digest("vault-trash/v1\x00" + id)
}

// encodeTrashは本文鍵・元の登録情報・削除日時・削除中の印を新しいnonceで認証暗号化する。
// AADには通常索引と領域を分けたIDのHMACを使い、直列化した平文を消去する。
func (s *Store) encodeTrash(record TrashRecord) ([]byte, error) {
	plain, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	nonce := make([]byte, s.records.NonceSize())
	rand.Read(nonce)
	return s.records.Seal(nonce, nonce, plain, s.trashDigest(record.ID)), nil
}

// decodeTrashはゴミ箱キーをAADとして認証し、本文IDとレコードIDの一致・削除日時・鍵長・使用量との整合を検証する。
// 暗号文の別IDへの移動や参照の改ざんを拒否し、不採用の本文鍵と復号用平文は消去する。
func (s *Store) decodeTrash(digest, value []byte) (TrashRecord, error) {
	if len(value) < s.records.NonceSize()+s.records.Overhead() || len(value) > maxRecordSize {
		return TrashRecord{}, errors.New("ゴミ箱の登録情報のサイズが不正です")
	}

	nonce := value[:s.records.NonceSize()]
	plain, err := s.records.Open(nil, nonce, value[s.records.NonceSize():], digest)
	if err != nil {
		return TrashRecord{}, errors.New("ゴミ箱の登録情報の改ざんまたは破損を検出しました")
	}
	defer clear(plain)

	var record TrashRecord
	if err := json.Unmarshal(plain, &record); err != nil {
		clear(record.Entry.Key)
		return TrashRecord{}, err
	}

	if err := s.validateEntry(record.Entry); err != nil {
		clear(record.Entry.Key)
		return TrashRecord{}, err
	}

	if record.ID != record.Entry.Object || record.DeletedAt.IsZero() ||
		!hmac.Equal(digest, s.trashDigest(record.ID)) || s.state.TrashCount == 0 || record.Entry.Size > s.state.TrashTotal {
		clear(record.Entry.Key)
		return TrashRecord{}, errors.New("ゴミ箱の登録情報と管理情報が一致しません")
	}

	return record, nil
}

// ForEachTrashはゴミ箱情報を1件ずつ認証復号し、削除中の履歴も含めて総件数・容量を管理情報と照合する。本文は開かず、
// コールバック終了時に本文鍵を消去するため、後で使う側は独立したコピーを保持する。
func (s *Store) ForEachTrash(visit func(TrashRecord) error) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	return s.db.View(func(tx *bolt.Tx) error {
		count := 0
		var total int64
		bucket := tx.Bucket(trashBucket)
		if bucket != nil {
			if err := bucket.ForEach(func(k, v []byte) error {
				record, err := s.decodeTrash(k, v)
				if err != nil {
					return err
				}
				defer clear(record.Entry.Key)

				count++
				total += record.Entry.Size
				if count > s.state.TrashCount || total > s.state.TrashTotal {
					return errors.New("ゴミ箱の件数・容量が一致しません")
				}

				return visit(record)
			}); err != nil {
				return err
			}
		}

		if count != s.state.TrashCount || total != s.state.TrashTotal {
			return errors.New("ゴミ箱の件数・容量が一致しません")
		}

		return nil
	})
}

// Deleteは本文を変更せず、通常索引からゴミ箱への移動と両方の件数・容量を同じトランザクションで更新する。
// 同じ本文IDのゴミ箱への上書きを拒否し、合計使用量は解放しない。確認操作はこの層では行わない。
func (s *Store) Delete(name string) error {
	entry, err := s.Entry(name)
	if err != nil {
		return err
	}
	defer clear(entry.Key)

	record := TrashRecord{ID: entry.Object, Entry: entry, DeletedAt: time.Now().UTC()}
	encoded, err := s.encodeTrash(record)
	if err != nil {
		return err
	}

	next := s.state
	next.Count--
	next.Total -= entry.Size
	next.TrashCount++
	next.TrashTotal += entry.Size
	return s.updateTrashState(&next, func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(trashBucket)
		if err != nil {
			return err
		}

		digest := s.trashDigest(record.ID)
		if bucket.Get(digest) != nil {
			return errors.New("同じ本文がすでにゴミ箱にあります")
		}

		if err := bucket.Put(digest, encoded); err != nil {
			return err
		}

		if err := s.removeListEntry(tx, &next, entry); err != nil {
			return err
		}

		return tx.Bucket(entryBucket).Delete(s.digest(name))
	})
}

// updateTrashStateは変更後の使用量を検証し、索引操作と暗号化管理情報を同じDBトランザクションで保存する。
// 成功後だけセッションの使用量を更新し、同期失敗では反映済みの可能性を報告して再読込を促す。
func (s *Store) updateTrashState(next *manifest, update func(*bolt.Tx) error) error {
	if err := next.validateUsage(); err != nil {
		return err
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		if err := update(tx); err != nil {
			return err
		}

		sealed, err := s.sealState(*next)
		if err != nil {
			return err
		}

		return tx.Bucket(stateBucket).Put(stateKey, sealed)
	}); err != nil {
		return fmt.Errorf("ゴミ箱索引の更新に失敗しました（更新済みの可能性があります。再度開いて確認してください）: %w", err)
	}

	s.state = *next
	return nil
}

// RestoreTrashは名前が完全一致する最新の削除履歴を選び、本文の存在・権限・サイズを確認して通常索引へ原子的に戻す。
// 既存名と完全削除開始済みの履歴は拒否し、元の更新日時を保つ。本文の認証は復元時には行わず、取得時に行う。
func (s *Store) RestoreTrash(name string) error {
	entry, err := s.Entry(name)
	if err == nil {
		clear(entry.Key)
		return errors.New("同名の登録があるため復元できません")
	}

	if !errors.Is(err, ErrEntryNotFound) {
		return err
	}

	var latest TrashRecord
	defer func() { clear(latest.Entry.Key) }()
	if err := s.ForEachTrash(func(record TrashRecord) error {
		if record.Entry.Name == name && (latest.ID == "" || record.DeletedAt.After(latest.DeletedAt) ||
			(record.DeletedAt.Equal(latest.DeletedAt) && record.ID > latest.ID)) {
			clear(latest.Entry.Key)
			latest = record
			latest.Entry.Key = append([]byte(nil), record.Entry.Key...)
		}

		return nil
	}); err != nil {
		return err
	}

	if latest.ID == "" {
		return errors.New("指定した登録名がゴミ箱に見つかりません")
	}

	if latest.Purging {
		return errors.New("完全削除を開始したデータは復元できません。trash emptyを再実行してください")
	}

	if err := s.checkTrashObject(latest.Entry); err != nil {
		return err
	}

	encoded, err := s.encodeEntry(latest.Entry)
	if err != nil {
		return err
	}

	next := s.state
	next.Count++
	next.Total += latest.Entry.Size
	next.TrashCount--
	next.TrashTotal -= latest.Entry.Size
	return s.updateTrashState(&next, func(tx *bolt.Tx) error {
		if err := s.addListEntry(tx, &next, latest.Entry, nil); err != nil {
			return err
		}

		if err := tx.Bucket(entryBucket).Put(s.digest(name), encoded); err != nil {
			return err
		}

		return tx.Bucket(trashBucket).Delete(s.trashDigest(latest.ID))
	})
}

// checkTrashObjectは復元前に本文の存在・通常ファイルとしての種別・アクセス制限・リンク・保存サイズを確認する。
// 全文の復号やタグ検証は行わず、内容の認証は取得時まで保留する。
func (s *Store) checkTrashObject(entry Entry) error {
	if err := s.checkObjects(); err != nil {
		return err
	}

	f, err := openStorageFile(s.root, objectPath(entry.Object), os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	if info.Size() != objectFileSize(entry.Size) {
		return errors.New("ゴミ箱の暗号化本文のサイズが一致しません")
	}

	return nil
}

// purgeItemは本文鍵を持たず、完全削除に必要な参照だけを最大1024件保持する。
type purgeItem struct {
	id      string
	size    int64
	encoded []byte
}

// markTrashBatchは先頭から最大1024件の削除中フラグを認証付き索引へ同一トランザクションで保存する。
// 本文を消す前にこのコミットが成功する必要があり、失敗時は本文削除へ進まない。
// 保持するバッチには本文鍵の平文を含めない。
func (s *Store) markTrashBatch() ([]purgeItem, error) {
	var batch []purgeItem
	err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(trashBucket)
		cursor := bucket.Cursor()
		for k, v := cursor.First(); k != nil && len(batch) < 1024; k, v = cursor.Next() {
			record, err := s.decodeTrash(k, v)
			if err != nil {
				return err
			}

			record.Purging = true
			encoded, err := s.encodeTrash(record)
			clear(record.Entry.Key)
			if err != nil {
				return err
			}

			batch = append(batch, purgeItem{id: record.ID, size: record.Entry.Size, encoded: encoded})
		}

		// カーソル走査を終えてから更新し、ページ分割による走査の乱れを避ける。
		for _, item := range batch {
			if err := bucket.Put(s.trashDigest(item.id), item.encoded); err != nil {
				return err
			}
		}

		return nil
	})
	return batch, err
}

// EmptyTrashは秘密を再確認してからゴミ箱を削除し、新しいルート鍵で現在の索引だけを別DBへ再構築する。
// 最新manifestだけを保存し、削除済み登録や再構築前の暗号文を公開DBへ引き継がない。
// ゴミ箱が空でも再構築し、削除後の容量不足・異常終了から再試行できる。本文の再暗号化と物理消去は行わない。
func (s *Store) EmptyTrash(password, key []byte) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	// 誤った秘密でDBを包み直す前に拒否し、認証失敗時にはゴミ箱も変更しない。
	matching, err := s.passwordMatches(password, key)
	if err != nil {
		return err
	}

	if !matching {
		return errors.New("パスワード・キーファイルが違うため、ゴミ箱の削除を中止しました")
	}

	if err := s.purgeTrash(); err != nil {
		return err
	}

	if err := s.rotateIndex(s.Settings(), password, key); err != nil {
		// 公開後の同期・再読込失敗は内側のエラーに明示されるため、ここでは未公開とは断定しない。
		return fmt.Errorf("ゴミ箱は削除済みですが、索引の再構築処理でエラーが発生しました。trash emptyを再実行してください: %w", err)
	}

	return nil
}

// purgeTrashはゴミ箱索引を全件検証し、最大1024件ずつ削除中フラグのコミット、本文削除、ディレクトリ同期、
// 索引と使用量の更新の順に処理する。途中失敗時は未完了分の印と容量計上を残し、欠落済み本文も再実行で片付ける。
// SSDやバックアップの物理消去は保証しない。
func (s *Store) purgeTrash() error {
	if err := s.ForEachTrash(func(TrashRecord) error { return nil }); err != nil {
		return err
	}

	for s.state.TrashCount > 0 {
		if err := s.checkObjects(); err != nil {
			return err
		}

		batch, err := s.markTrashBatch()
		if err != nil {
			return fmt.Errorf("完全削除の開始を記録できません（記録済みの可能性があります）: %w", err)
		}

		for _, item := range batch {
			// 本文が既に消えている場合も空にする。リンクや別種のファイルは削除しない。
			info, err := s.root.Lstat(objectPath(item.id))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}

			if err == nil && !info.Mode().IsRegular() {
				return errors.New("ゴミ箱の本文が通常ファイルではありません。安全のため完全削除を中止しました")
			}

			if err := s.root.Remove(objectPath(item.id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("ゴミ箱の本文を完全削除できません。trash emptyを再実行してください: %w", err)
			}
		}

		if err := s.syncDirectory(objectsName); err != nil {
			return fmt.Errorf("本文の削除の同期に失敗しました。trash emptyを再実行してください: %w", err)
		}

		next := s.state
		for _, item := range batch {
			next.TrashCount--
			next.TrashTotal -= item.size
		}

		if err := s.updateTrashState(&next, func(tx *bolt.Tx) error {
			for _, item := range batch {
				if err := tx.Bucket(trashBucket).Delete(s.trashDigest(item.id)); err != nil {
					return err
				}
			}

			return nil
		}); err != nil {
			return err
		}
	}

	return nil
}
