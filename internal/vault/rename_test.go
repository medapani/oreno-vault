package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// snapshotRenameDBは小さな試験用DBの全バケットをコピーし、失敗時の論理的な全ロールバックを照合する。
// 暗号文だけを保持し、本文鍵などの復号データは出力しない。
func snapshotRenameDB(t *testing.T, s *Store) map[string]map[string][]byte {
	t.Helper()
	result := make(map[string]map[string][]byte)
	if err := s.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			values := make(map[string][]byte)
			result[string(name)] = values
			return bucket.ForEach(func(key, value []byte) error {
				values[string(key)] = bytes.Clone(value)
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}

	return result
}

// TestRenamePreservesBodyAndQuotaは全種類で本文・本文鍵・容量・更新日時を維持し、新名の認証・一覧順を確認する。
func TestRenamePreservesBodyAndQuota(t *testing.T) {
	for _, kind := range []string{"note", "file", "directory"} {
		t.Run(kind, func(t *testing.T) {
			s, dir, password, key := testStore(t, DefaultSettings())
			body := []byte("body that must not change")
			if err := s.Put("old", kind, bytes.NewReader(body), false); err != nil {
				t.Fatal(err)
			}

			original, err := s.Entry("old")
			if err != nil {
				t.Fatal(err)
			}
			defer clear(original.Key)
			bodyPath := filepath.Join(dir, objectPath(original.Object))
			ciphertext, err := os.ReadFile(bodyPath)
			if err != nil {
				t.Fatal(err)
			}
			state := s.state
			if err := s.Rename("old", "新しい 名前"); err != nil {
				t.Fatal(err)
			}

			renamed, err := s.Entry("新しい 名前")
			if err != nil {
				t.Fatal(err)
			}
			defer clear(renamed.Key)
			if renamed.Kind != original.Kind || renamed.Object != original.Object || renamed.Size != original.Size || !bytes.Equal(renamed.Key, original.Key) || !renamed.Updated.Equal(original.Updated) {
				t.Fatal("名前以外の登録情報が変わりました")
			}
			if s.state.Count != state.Count || s.state.Total != state.Total || s.state.TrashCount != state.TrashCount || s.state.TrashTotal != state.TrashTotal || !bytes.Equal(s.state.RootKey, state.RootKey) {
				t.Fatal("件数・使用量・ルート鍵が変わりました")
			}
			if _, err := s.Entry("old"); !errors.Is(err, ErrEntryNotFound) {
				t.Fatal("旧名で取得できました", err)
			}

			after, err := os.ReadFile(bodyPath)
			if err != nil || !bytes.Equal(ciphertext, after) || !bytes.Equal(copyTestEntry(t, s, "新しい 名前"), body) {
				t.Fatal("本文が再暗号化または変更されました", err)
			}

			// 新しい暗号文を旧名のAADで認証できないことを直接確認する。
			if err := s.db.View(func(tx *bolt.Tx) error {
				value := tx.Bucket(entryBucket).Get(s.digest(renamed.Name))
				plain, err := s.records.Open(nil, value[:s.records.NonceSize()], value[s.records.NonceSize():], s.digest("old"))
				clear(plain)
				if err == nil {
					return errors.New("新しい登録が旧名のAADで認証できました")
				}

				return nil
			}); err != nil {
				t.Fatal(err)
			}

			if err := s.Unlock(password, key); err != nil {
				t.Fatal(err)
			}
			assertListOrder(t, s, []listItem{{name: renamed.Name, updated: renamed.Updated}})
		})
	}
}

// TestRenameRepeatedIndexUpdatesは多数の名前変更で両索引の回転と日時順を検証し、日時と使用枠を維持することを確認する。
func TestRenameRepeatedIndexUpdates(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	const count = 40
	entries := make([]listItem, 0, count)
	for i := range count {
		name := fmt.Sprintf("old-%03d", i)
		updated := time.Date(2020, 1, 1, 0, 0, i%3, 0, time.UTC)
		saveListTestEntry(t, s, name, updated)
		entries = append(entries, listItem{name: name, updated: updated})
	}

	for i := range count {
		name := fmt.Sprintf("new-%03d", count-i)
		if err := s.Rename(entries[i].name, name); err != nil {
			t.Fatal(err)
		}

		entry, err := s.Entry(name)
		if err != nil {
			t.Fatal(err)
		}
		clear(entry.Key)
		if !entry.Updated.Equal(entries[i].updated) {
			t.Fatal("名前変更で更新日時が変わりました")
		}
		entries[i] = listItem{name: name, updated: entry.Updated}
		assertListOrder(t, s, entries)
	}

	if s.state.Count != count || s.state.Total != 0 {
		t.Fatal("名前変更で使用枠が変わりました")
	}
}

// TestRenameRejectsUnsafeRequestsは存在しない名前・重複先・不正な名前を拒否し、同じ名前は更新しないことを確認する。
func TestRenameRejectsUnsafeRequests(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	for _, name := range []string{"old", "target"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshotRenameDB(t, s)
	for _, pair := range [][2]string{
		{"missing", "new"}, {"missing", "missing"}, {"old", "target"}, {"old", ""},
		{"", "new"}, {"old", "bad\nname"}, {"old", "bad\u200bname"}, {"old", strings.Repeat("x", 201)}, {"old", string([]byte{0xff})},
	} {
		if err := s.Rename(pair[0], pair[1]); err == nil {
			t.Fatal("不正な名前変更を許可しました")
		}
		if !reflect.DeepEqual(before, snapshotRenameDB(t, s)) {
			t.Fatal("拒否した名前変更が索引を更新しました")
		}
	}

	if err := s.Rename("old", "old"); err != nil || !reflect.DeepEqual(before, snapshotRenameDB(t, s)) {
		t.Fatal("同じ名前で索引や更新日時が変わりました", err)
	}

	// 名前をファイルパスとして利用せず、HMACの識別子としてのみ使う。
	if err := s.Rename("old", "../../label"); err != nil || string(copyTestEntry(t, s, "../../label")) != "old" {
		t.Fatal("登録名をファイルパスと混同しました", err)
	}
}

// TestRenameFailureRollsBackIndexesはNAME木の変更後にUPDATED木で失敗させ、登録と両索引・manifestが戻ることを検証する。
func TestRenameFailureRollsBackIndexes(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	for _, name := range []string{"a", "b", "c"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}
	root := bytes.Clone(s.state.ListRoots[ListByUpdated])
	var original []byte
	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(updatedOrderBucket)
		original = bytes.Clone(bucket.Get(root))
		invalid := bytes.Clone(original)
		invalid[len(invalid)-1] ^= 1
		return bucket.Put(root, invalid)
	}); err != nil {
		t.Fatal(err)
	}
	before := snapshotRenameDB(t, s)
	state, err := json.Marshal(s.state)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(state)
	if err := s.Rename("a", "renamed"); err == nil {
		t.Fatal("破損した索引で名前変更を確定しました")
	}
	afterState, err := json.Marshal(s.state)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(afterState)
	if !bytes.Equal(state, afterState) || !reflect.DeepEqual(before, snapshotRenameDB(t, s)) {
		t.Fatal("途中失敗の変更がDBまたはメモリに残りました")
	}

	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(updatedOrderBucket).Put(root, original) }); err != nil {
		t.Fatal(err)
	}
	if err := s.verifyListIndexes(); err != nil || string(copyTestEntry(t, s, "a")) != "a" {
		t.Fatal("失敗した名前変更で本文や索引を壊しました", err)
	}
}

// TestRenamePreservesTrashHistoryは過去の同名履歴を変更せず、ゴミ箱だけにある名前を変更先として許可することを確認する。
func TestRenamePreservesTrashHistory(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	if err := s.Put("history", "note", strings.NewReader("old version"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("history"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("current", "note", strings.NewReader("current version"), false); err != nil {
		t.Fatal(err)
	}

	before := snapshotRenameDB(t, s)[string(trashBucket)]
	if err := s.Rename("current", "history"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, snapshotRenameDB(t, s)[string(trashBucket)]) {
		t.Fatal("名前変更でゴミ箱の履歴を変更しました")
	}
	if err := s.Rename("history", "History"); err != nil {
		t.Fatal("大文字小文字だけの名前変更ができません", err)
	}
	if err := s.RestoreTrash("history"); err != nil || string(copyTestEntry(t, s, "history")) != "old version" || string(copyTestEntry(t, s, "History")) != "current version" {
		t.Fatal("過去の履歴や現在の本文が壊れました", err)
	}
}
