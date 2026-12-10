package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// 削除・復元の境界はpurgeTrashで検証し、EmptyTrashの再構築はtrash_rebuild_test.goで検証する。

// TestTrashLifecycleは本文不変、ゴミ箱だけの再読込、同名履歴、復元、完全削除を検証する。
func TestTrashLifecycle(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	if err := s.Put("日記", "note", strings.NewReader("old"), false); err != nil {
		t.Fatal(err)
	}

	original, err := s.Entry("日記")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original.Key)

	bodyPath := filepath.Join(dir, objectPath(original.Object))
	before, err := os.ReadFile(bodyPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("日記"); err != nil {
		t.Fatal(err)
	}

	after, err := os.ReadFile(bodyPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("ゴミ箱移動が本文を変更しました", err)
	}

	if _, err := s.Entry("日記"); !errors.Is(err, ErrEntryNotFound) {
		t.Fatal("通常の索引に残っています", err)
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}

	count := 0
	if err := s.ForEachTrash(func(record TrashRecord) error {
		count++
		if record.Entry.Name != "日記" || record.Entry.Object != original.Object || record.DeletedAt.Before(original.Updated) {
			t.Fatal("ゴミ箱の登録情報が不正です", record)
		}

		return nil
	}); err != nil || count != 1 {
		t.Fatal("ゴミ箱だけの状態を読めません", count, err)
	}

	if err := s.Put("日記", "note", strings.NewReader("new"), false); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("日記"); err == nil {
		t.Fatal("既存名を上書きしました")
	}

	if err := s.Delete("日記"); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("日記"); err != nil {
		t.Fatal(err)
	}

	if got := string(copyTestEntry(t, s, "日記")); got != "new" {
		t.Fatal("最新履歴が戻りません", got)
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(bodyPath); !os.IsNotExist(err) {
		t.Fatal("古い本文が完全削除されません", err)
	}

	if got := string(copyTestEntry(t, s, "日記")); got != "new" {
		t.Fatal("完全削除が通常データを壊しました", got)
	}

	if s.state.Count != 1 || s.state.Total != 3 || s.state.TrashCount != 0 || s.state.TrashTotal != 0 {
		t.Fatal("容量・件数が一致しません", s.state)
	}
}

// TestTrashRetainsQuotaはrmで容量と件数が解放されず、完全削除後に解放されることを確認する。
func TestTrashRetainsQuota(t *testing.T) {
	settings := DefaultSettings()
	settings.MaxTotalSize, settings.MaxItemSize, settings.MaxEntries = MiB, MiB, 2
	s, _, _, _ := testStore(t, settings)
	data := bytes.Repeat([]byte("a"), int(MiB))
	if err := s.Put("full", "file", bytes.NewReader(data), false); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("full"); err != nil {
		t.Fatal(err)
	}

	if err := s.Put("overflow", "note", strings.NewReader("x"), false); err == nil {
		t.Fatal("ゴミ箱の容量を無視しました")
	}

	if err := s.Put("zero", "note", strings.NewReader(""), false); err != nil {
		t.Fatal(err)
	}

	if err := s.Put("third", "note", strings.NewReader(""), false); err == nil {
		t.Fatal("ゴミ箱の件数を無視しました")
	}

	if err := s.Delete("zero"); err != nil {
		t.Fatal(err)
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal(err)
	}

	if err := s.Put("full", "file", bytes.NewReader(data), false); err != nil {
		t.Fatal("完全削除後も容量が解放されません", err)
	}
}

// TestTrashInterruptedPurgeは本文削除済み・索引残存の状態と削除失敗からの再実行を検証する。
func TestTrashInterruptedPurge(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	if err := s.Put("memo", "note", strings.NewReader("secret"), false); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("memo"); err != nil {
		t.Fatal(err)
	}

	batch, err := s.markTrashBatch()
	if err != nil || len(batch) != 1 {
		t.Fatal(err)
	}

	path := filepath.Join(dir, objectPath(batch[0].id))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	// 非空ディレクトリを置き、OSや実行権限に依存せず削除エラーを発生させる。
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(path, "block"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := s.purgeTrash(); err == nil {
		t.Fatal("削除エラーを隠しました")
	}

	if s.state.TrashCount != 1 || s.state.TrashTotal != 6 {
		t.Fatal("未完了の容量を解放しました")
	}

	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("memo"); err == nil {
		t.Fatal("完全削除開始後の本文を復元しました")
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal("消えた本文を再処理できません", err)
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal("空のゴミ箱を処理できません", err)
	}
}

// TestTrashRotationAndLegacyBucketは既存索引への追加とパスワード更新時のゴミ箱の保持を検証する。
func TestTrashRotationAndLegacyBucket(t *testing.T) {
	s, _, password, key := testStore(t, DefaultSettings())
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(trashBucket) }); err != nil {
		t.Fatal(err)
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal("旧索引を再読込できません", err)
	}

	if err := s.ForEachTrash(func(TrashRecord) error { return nil }); err != nil {
		t.Fatal("旧索引の空ゴミ箱を読めません", err)
	}

	for _, name := range []string{"restore", "purging"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}

		if err := s.Delete(name); err != nil {
			t.Fatal(err)
		}
	}

	// 削除中の印も通常履歴と同様、新しい索引鍵へ引き継ぐ。
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(trashBucket)
		return bucket.ForEach(func(k, v []byte) error {
			record, err := s.decodeTrash(k, v)
			if err != nil {
				return err
			}
			defer clear(record.Entry.Key)

			if record.Entry.Name != "purging" {
				return nil
			}

			record.Purging = true
			encoded, err := s.encodeTrash(record)
			if err != nil {
				return err
			}

			return bucket.Put(k, encoded)
		})
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.ChangeSettings(s.Settings(), []byte("new-password"), key); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("restore"); err != nil {
		t.Fatal(err)
	}

	if got := string(copyTestEntry(t, s, "restore")); got != "restore" {
		t.Fatal(got)
	}

	if err := s.RestoreTrash("purging"); err == nil {
		t.Fatal("削除中の印を失いました")
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal(err)
	}
}

// TestTrashRejectsTamperingは値の改ざんと、異なるキーへの暗号文の移動を拒否する。
func TestTrashRejectsTampering(t *testing.T) {
	for _, change := range []string{"ciphertext", "key", "id"} {
		t.Run(change, func(t *testing.T) {
			s, _, _, _ := testStore(t, DefaultSettings())
			if err := s.Put("memo", "note", strings.NewReader("x"), false); err != nil {
				t.Fatal(err)
			}

			if err := s.Delete("memo"); err != nil {
				t.Fatal(err)
			}

			if err := s.db.Update(func(tx *bolt.Tx) error {
				bucket := tx.Bucket(trashBucket)
				k, v := bucket.Cursor().First()
				key, value := bytes.Clone(k), bytes.Clone(v)
				switch change {
				case "ciphertext":
					value[len(value)-1] ^= 1
				case "key":
					if err := bucket.Delete(key); err != nil {
						return err
					}

					key[0] ^= 1
				case "id":
					record, err := s.decodeTrash(key, value)
					if err != nil {
						return err
					}
					defer clear(record.Entry.Key)

					record.Entry.Object = randomID()
					value, err = s.encodeTrash(record)
					if err != nil {
						return err
					}
				}

				return bucket.Put(key, value)
			}); err != nil {
				t.Fatal(err)
			}

			if err := s.purgeTrash(); err == nil {
				t.Fatal("破損した索引のまま完全削除しました")
			}
		})
	}
}

// TestTrashMissingBodyCleanupは既に欠落した本文も完全削除の対象として片付ける仕様を確認する。
func TestTrashMissingBodyCleanup(t *testing.T) {
	s, dir, _, _ := testStore(t, DefaultSettings())
	if err := s.Put("missing", "note", strings.NewReader("data"), false); err != nil {
		t.Fatal(err)
	}

	entry, err := s.Entry("missing")
	if err != nil {
		t.Fatal(err)
	}
	clear(entry.Key)

	if err := s.Delete("missing"); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(dir, objectPath(entry.Object))); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("missing"); err == nil {
		t.Fatal("存在しない本文を復元しました")
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal("欠落した本文の索引を片付けられません", err)
	}
}

// TestTrashMultipleBatchesは1024件を超える索引の鍵更新・完全削除で、境界の取りこぼしを検出する。
func TestTrashMultipleBatches(t *testing.T) {
	s, _, _, key := testStore(t, DefaultSettings())
	if err := s.ensureObjects(); err != nil {
		t.Fatal(err)
	}

	// 本文は欠落済みとして、容量ゼロの認証済みゴミ箱索引をまとめて用意する。
	next := s.state
	next.TrashCount = 1025
	if err := s.updateTrashState(&next, func(tx *bolt.Tx) error {
		for i := 0; i < next.TrashCount; i++ {
			id := randomID()
			record := TrashRecord{ID: id, Entry: Entry{
				Name: "batch", Kind: "note", Updated: time.Now().UTC(), Object: id, Key: bytes.Repeat([]byte{42}, KeySize),
			}, DeletedAt: time.Now().UTC()}
			encoded, err := s.encodeTrash(record)
			clear(record.Entry.Key)
			if err != nil {
				return err
			}

			if err := tx.Bucket(trashBucket).Put(s.trashDigest(id), encoded); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.ChangeSettings(s.Settings(), []byte("batch-password"), key); err != nil {
		t.Fatal("バッチ境界をまたぐパスワード変更に失敗しました", err)
	}

	count := 0
	if err := s.ForEachTrash(func(TrashRecord) error {
		count++
		return nil
	}); err != nil || count != 1025 {
		t.Fatal("パスワード変更で履歴を失いました", count, err)
	}

	if err := s.purgeTrash(); err != nil {
		t.Fatal("バッチ境界をまたぐ完全削除に失敗しました", err)
	}

	if err := s.ForEachTrash(func(TrashRecord) error {
		t.Fatal("索引が残っています")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
