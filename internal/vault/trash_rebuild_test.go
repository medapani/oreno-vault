package vault

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// snapshotTrashRebuildCiphertextsは試験対象DBの現在の暗号文だけをコピーし、再構築後の物理的残留と照合する。
// 全件保持は小さな試験データだけで行い、実装の再構築は一定件数ずつ処理する。
func snapshotTrashRebuildCiphertexts(t *testing.T, s *Store) [][]byte {
	t.Helper()
	var values [][]byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{stateBucket, entryBucket, trashBucket, nameOrderBucket, updatedOrderBucket} {
			if err := tx.Bucket(name).ForEach(func(_, value []byte) error {
				values = append(values, bytes.Clone(value))
				return nil
			}); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}

	return values
}

// assertTrashRebuildRemovedCiphertextsは公開DBの通常読取で、再構築前の暗号文を引き継いでいないか確認する。
// SSDの未割当領域や外部バックアップの消去を検証するものではない。
func assertTrashRebuildRemovedCiphertexts(t *testing.T, dir string, values [][]byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, dataName))
	if err != nil {
		t.Fatal(err)
	}

	for i, value := range values {
		if len(value) != 0 && bytes.Contains(data, value) {
			t.Fatalf("再構築前の暗号文%dが公開DBへ残っています", i)
		}
	}
}

// TestEmptyTrashRebuildRemovesResidueは削除済み索引・manifest・ノードの旧暗号文を公開DBへコピーしないことを検証する。
// 残存本文の暗号文・本文鍵・日時・一覧順は維持し、同じパスワードで再認証できることも確認する。
func TestEmptyTrashRebuildRemovesResidue(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	names := []string{"zeta", "alpha", "日本語"}
	expected := make([]listItem, 0, len(names))
	keepers := make([]Entry, 0, len(names))
	bodies := make([][]byte, 0, len(names))
	for _, name := range names {
		if err := s.Put(name, "note", strings.NewReader("keep:"+name), false); err != nil {
			t.Fatal(err)
		}

		entry, err := s.Entry(name)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(entry.Key)
		keepers = append(keepers, entry)
		expected = append(expected, listItem{name: name, updated: entry.Updated})
		body, err := os.ReadFile(filepath.Join(dir, objectPath(entry.Object)))
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, body)
	}

	const removedCount = 80
	removedObjects := make([]string, 0, removedCount)
	for i := range removedCount {
		name := fmt.Sprintf("deleted-%03d", i)
		if err := s.Put(name, "note", strings.NewReader("deleted-body"), false); err != nil {
			t.Fatal(err)
		}

		entry, err := s.Entry(name)
		if err != nil {
			t.Fatal(err)
		}
		clear(entry.Key)
		removedObjects = append(removedObjects, entry.Object)
		if err := s.Delete(name); err != nil {
			t.Fatal(err)
		}
	}

	// 削除中フラグがある履歴からも、安全に再試行できることと旧履歴の残留排除を調べる。
	if _, err := s.markTrashBatch(); err != nil {
		t.Fatal(err)
	}

	old := snapshotTrashRebuildCiphertexts(t, s)
	oldRoot := bytes.Clone(s.state.RootKey)
	defer clear(oldRoot)
	settings := s.Settings()
	if err := s.EmptyTrash(password, key); err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(oldRoot, s.state.RootKey) || s.Settings() != settings || s.state.TrashCount != 0 || s.state.TrashTotal != 0 {
		t.Fatal("鍵更新・設定維持・ゴミ箱の消去が正しくありません")
	}
	assertTrashRebuildRemovedCiphertexts(t, dir, old)
	assertListOrder(t, s, expected)

	for _, object := range removedObjects {
		if _, err := os.Stat(filepath.Join(dir, objectPath(object))); !os.IsNotExist(err) {
			t.Fatal("完全削除した本文が残っています", err)
		}
	}

	for i, before := range keepers {
		after, err := s.Entry(before.Name)
		if err != nil {
			t.Fatal(err)
		}
		if after.Object != before.Object || after.Updated != before.Updated || !bytes.Equal(after.Key, before.Key) {
			t.Fatal("残存登録の本文情報を変更しました")
		}
		clear(after.Key)

		body, err := os.ReadFile(filepath.Join(dir, objectPath(before.Object)))
		if err != nil || !bytes.Equal(body, bodies[i]) || string(copyTestEntry(t, s, before.Name)) != "keep:"+before.Name {
			t.Fatal("再構築が残存本文を変更しました", err)
		}
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal("同じ秘密で再認証できません", err)
	}
	assertListOrder(t, s, expected)
}

// TestEmptyTrashRebuildWhenAlreadyEmptyは空のゴミ箱でも毎回別DBと新ルート鍵へ更新し、過去manifestを除くことを検証する。
func TestEmptyTrashRebuildWhenAlreadyEmpty(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	for range 2 {
		old := snapshotTrashRebuildCiphertexts(t, s)
		oldRoot := bytes.Clone(s.state.RootKey)
		info, err := os.Stat(filepath.Join(dir, dataName))
		if err != nil {
			t.Fatal(err)
		}

		if err := s.EmptyTrash(password, key); err != nil {
			t.Fatal(err)
		}

		after, err := os.Stat(filepath.Join(dir, dataName))
		if err != nil || os.SameFile(info, after) || bytes.Equal(oldRoot, s.state.RootKey) {
			t.Fatal("空のゴミ箱で再構築を省略しました", err)
		}
		clear(oldRoot)
		assertTrashRebuildRemovedCiphertexts(t, dir, old)
	}
}

// TestEmptyTrashRebuildRejectsWrongSecretsは再構築用の秘密が不正な場合、削除・書き換えへ進まないことを検証する。
func TestEmptyTrashRebuildRejectsWrongSecrets(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	if err := s.Put("memo", "note", strings.NewReader("body"), false); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("memo"); err != nil {
		t.Fatal(err)
	}

	before, err := os.ReadFile(filepath.Join(dir, dataName))
	if err != nil {
		t.Fatal(err)
	}

	for _, secrets := range [][2][]byte{{[]byte("wrong-password"), key}, {password, bytes.Repeat([]byte{1}, KeySize)}, {password, []byte{1}}} {
		if err := s.EmptyTrash(secrets[0], secrets[1]); err == nil {
			t.Fatal("誤った秘密でゴミ箱の削除へ進みました")
		}

		after, err := os.ReadFile(filepath.Join(dir, dataName))
		if err != nil || !bytes.Equal(before, after) || s.state.TrashCount != 1 {
			t.Fatal("認証失敗時にDBが変わりました", err)
		}
	}

	if err := s.RestoreTrash("memo"); err != nil || string(copyTestEntry(t, s, "memo")) != "body" {
		t.Fatal("認証失敗で本文が消えました", err)
	}
}

// TestEmptyTrashRebuildFailureCanRetryは削除後の再構築失敗を区別し、ゴミ箱0件から再実行して残留を除去できることを検証する。
func TestEmptyTrashRebuildFailureCanRetry(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	for _, name := range []string{"keep", "remove"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.Delete("remove"); err != nil {
		t.Fatal(err)
	}

	digest := s.digest("keep")
	var original []byte
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(entryBucket)
		original = bytes.Clone(bucket.Get(digest))
		invalid := bytes.Clone(original)
		invalid[len(invalid)-1] ^= 1
		return bucket.Put(digest, invalid)
	}); err != nil {
		t.Fatal(err)
	}

	oldRoot := bytes.Clone(s.state.RootKey)
	defer clear(oldRoot)
	err := s.EmptyTrash(password, key)
	if err == nil || !strings.Contains(err.Error(), "ゴミ箱は削除済み") || !strings.Contains(err.Error(), "再実行") || s.state.TrashCount != 0 {
		t.Fatal("削除済み・再構築失敗の状態を報告しません", err)
	}

	if !bytes.Equal(oldRoot, s.state.RootKey) {
		t.Fatal("公開前の失敗でルート鍵を変更しました")
	}

	// 試験用の破損だけを元へ戻し、削除後に失敗した状態から再試行する。
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(entryBucket).Put(digest, original) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(password, key); err != nil {
		t.Fatal("再構築失敗後の状態を再読込できません", err)
	}

	old := snapshotTrashRebuildCiphertexts(t, s)
	if err := s.EmptyTrash(password, key); err != nil {
		t.Fatal("ゴミ箱0件から再構築を再試行できません", err)
	}

	if bytes.Equal(oldRoot, s.state.RootKey) || string(copyTestEntry(t, s, "keep")) != "keep" {
		t.Fatal("再実行後の索引・本文が不正です")
	}
	assertTrashRebuildRemovedCiphertexts(t, dir, old)
}
