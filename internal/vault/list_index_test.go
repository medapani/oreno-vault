package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// saveListTestEntryは本文を作らず索引だけを登録・更新し、一覧が本文ファイルを必要としないことも確認できるようにする。
func saveListTestEntry(t *testing.T, s *Store, name string, updated time.Time) {
	t.Helper()
	entry := Entry{Name: name, Kind: "note", Updated: updated, Object: randomID(), Key: bytes.Repeat([]byte{42}, KeySize)}
	defer clear(entry.Key)

	var previous *Entry
	old, err := s.Entry(name)
	if err == nil {
		previous = &old
		defer clear(old.Key)
	} else if err != ErrEntryNotFound {
		t.Fatal(err)
	}

	if err := s.saveEntry(entry, previous); err != nil {
		t.Fatal(err)
	}
}

// assertListOrderは独立したスライスの比較ソートを期待値に使い、両基準・逆順を暗号化木の結果と照合する。
// 比較用の一括保持は小さい試験データに限定し、実装側の一覧には使わない。
func assertListOrder(t *testing.T, s *Store, entries []listItem) {
	t.Helper()
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		for _, reverse := range []bool{false, true} {
			want := slices.Clone(entries)
			slices.SortFunc(want, func(a, b listItem) int {
				comparison := 0
				if order == ListByUpdated {
					comparison = b.updated.Compare(a.updated)
				}

				if comparison == 0 {
					comparison = strings.Compare(a.name, b.name)
				}

				if reverse {
					comparison = -comparison
				}

				return comparison
			})

			var got []listItem
			if err := s.ForEachOrdered(order, reverse, func(entry Entry) error {
				got = append(got, listItem{name: entry.Name, updated: entry.Updated})
				return nil
			}); err != nil {
				t.Fatalf("order=%d reverse=%v: %v", order, reverse, err)
			}

			if !slices.Equal(got, want) {
				t.Fatalf("順序が一致しません: order=%d reverse=%v\ngot=%v\nwant=%v", order, reverse, got, want)
			}
		}
	}
}

// TestListIndexRotationsAndMutationsは四種類の回転と多数の追加・更新・削除で、
// 名前・同時刻の比較・逆順・平衡を検証する。
func TestListIndexRotationsAndMutations(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, sequence := range []string{"cba", "abc", "cab", "acb"} {
		t.Run(sequence, func(t *testing.T) {
			s, _, _, _ := testStore(t, DefaultSettings())
			entries := make([]listItem, 0, len(sequence))
			for _, name := range strings.Split(sequence, "") {
				saveListTestEntry(t, s, name, base)
				entries = append(entries, listItem{name: name, updated: base})
				assertListOrder(t, s, entries)
			}
		})
	}

	s, _, password, key := testStore(t, DefaultSettings())
	var entries []listItem
	for i := range 127 {
		id := i * 37 % 127
		item := listItem{name: fmt.Sprintf("item-%03d", id), updated: base.Add(time.Duration(id%7) * time.Hour)}
		saveListTestEntry(t, s, item.name, item.updated)
		entries = append(entries, item)
	}

	for _, name := range []string{"A", "a", "日本語", "🙂", "a\u0301"} {
		saveListTestEntry(t, s, name, base)
		entries = append(entries, listItem{name: name, updated: base})
	}
	assertListOrder(t, s, entries)

	for i := range 40 {
		item := &entries[i]
		item.updated = base.Add(time.Duration(i%3-5) * time.Hour)
		saveListTestEntry(t, s, item.name, item.updated)
		assertListOrder(t, s, entries)
	}

	for len(entries) > 0 {
		index := len(entries) / 2
		if err := s.Delete(entries[index].name); err != nil {
			t.Fatal(err)
		}

		entries = slices.Delete(entries, index, index+1)
		assertListOrder(t, s, entries)
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal("空にした木を再読込できません", err)
	}
	assertListOrder(t, s, nil)
}

// TestListIndexRestoreAndPasswordChangeは更新・ゴミ箱移動・復元・再認証・鍵変更を経ても、
// 同じ比較順序を保持することを確認する。
func TestListIndexRestoreAndPasswordChange(t *testing.T) {
	s, _, password, key := testStore(t, DefaultSettings())
	for _, name := range []string{"z", "a", "m"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}

	var entries []listItem
	if err := s.ForEach(func(entry Entry) error {
		entries = append(entries, listItem{name: entry.Name, updated: entry.Updated})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete("m"); err != nil {
		t.Fatal(err)
	}

	if err := s.RestoreTrash("m"); err != nil {
		t.Fatal(err)
	}
	assertListOrder(t, s, entries)

	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}
	assertListOrder(t, s, entries)

	if err := s.ChangeSettings(s.Settings(), []byte("changed-password"), key); err != nil {
		t.Fatal(err)
	}
	assertListOrder(t, s, entries)
}

// removeListIndexFixtureは構築前のDB状態を用意し、既存の登録・ゴミ箱の暗号文は変更しない。
func removeListIndexFixture(t *testing.T, s *Store) {
	t.Helper()
	next := s.state
	next.ListVersion = 0
	next.ListRoots = [2][]byte{}
	sealed, err := s.sealState(next)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{nameOrderBucket, updatedOrderBucket} {
			if err := tx.DeleteBucket(name); err != nil {
				return err
			}
		}

		return tx.Bucket(stateBucket).Put(stateKey, sealed)
	}); err != nil {
		t.Fatal(err)
	}
	s.state = next
}

// TestListIndexFirstBuildは索引を初回構築しても本文とゴミ箱を保持し、次回認証でDBを作り直さないことを検証する。
func TestListIndexFirstBuild(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	for _, name := range []string{"b", "a"} {
		if err := s.Put(name, "note", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}

	before := copyTestEntry(t, s, "b")
	removeListIndexFixture(t, s)
	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}

	if s.state.ListVersion != listIndexVersion || !bytes.Equal(copyTestEntry(t, s, "b"), before) {
		t.Fatal("索引構築で本文が変わりました")
	}

	if err := s.RestoreTrash("a"); err != nil {
		t.Fatal("索引構築でゴミ箱が失われました", err)
	}

	path := filepath.Join(dir, dataName)
	beforeDB, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}

	afterDB, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(beforeDB, afterDB) {
		t.Fatal("索引構築済みのDBを再認証だけで書き換えました", err)
	}
}

// TestListIndexFailedBuildPreservesSourceは初回構築中の認証失敗で元DBを置換せず、一時ファイルも残さないことを検証する。
func TestListIndexFailedBuildPreservesSource(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	saveListTestEntry(t, s, "broken", time.Now().UTC())
	removeListIndexFixture(t, s)
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(entryBucket).Put(s.digest("broken"), []byte("broken")) }); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, dataName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Unlock(password, key); err == nil {
		t.Fatal("破損した登録から索引を構築しました")
	}

	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("構築失敗時に元DBを変更しました", err)
	}

	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, file := range files {
		if isTemporaryFile(file.Name()) {
			t.Fatal("構築失敗で一時DBが残っています", file.Name())
		}
	}
}

// TestListIndexRejectsCorruptionは到達ノードの改ざんと、到達しない余分なレコード・ネストも検出することを確認する。
func TestListIndexRejectsCorruption(t *testing.T) {
	for _, kind := range []string{"ciphertext", "other_tree", "missing_entry", "orphan_entry", "orphan_node", "nested_bucket", "missing_bucket"} {
		t.Run(kind, func(t *testing.T) {
			s, _, password, key := testStore(t, DefaultSettings())
			for _, name := range []string{"a", "b", "c"} {
				saveListTestEntry(t, s, name, time.Now().UTC())
			}

			if err := s.db.Update(func(tx *bolt.Tx) error {
				bucket := tx.Bucket(nameOrderBucket)
				root := s.state.ListRoots[ListByName]
				value := bytes.Clone(bucket.Get(root))
				switch kind {
				case "ciphertext":
					value[len(value)-1] ^= 1
					return bucket.Put(root, value)
				case "other_tree":
					return tx.Bucket(updatedOrderBucket).Put(root, value)
				case "missing_entry":
					return tx.Bucket(entryBucket).Delete(root)
				case "orphan_entry":
					return tx.Bucket(entryBucket).Put(s.digest("orphan"), tx.Bucket(entryBucket).Get(root))
				case "orphan_node":
					return bucket.Put(s.digest("orphan"), value)
				case "nested_bucket":
					_, err := bucket.CreateBucket([]byte("nested"))
					return err
				case "missing_bucket":
					return tx.DeleteBucket(nameOrderBucket)
				}

				return nil
			}); err != nil {
				t.Fatal(err)
			}

			order := ListByName
			if kind == "other_tree" {
				order = ListByUpdated
			}

			if err := s.ForEachOrdered(order, false, func(Entry) error { return nil }); err == nil {
				t.Fatal("破損した索引を正常に表示しました")
			}

			if kind == "missing_bucket" {
				if err := s.Unlock(password, key); err == nil {
					t.Fatal("構築済み索引の欠損を初回構築と見なしました")
				}
			}
		})
	}
}

// TestListNodesHideSortMetadataはノードへ名前・本文鍵を平文保存せず、
// 同じノードの再保存でもsaltと暗号文を更新することを確認する。
func TestListNodesHideSortMetadata(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	name := "private-sort-name-never-plaintext"
	saveListTestEntry(t, s, name, time.Now().UTC())
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		if err := s.db.Update(func(tx *bolt.Tx) error {
			tree, err := s.newListTree(tx, order)
			if err != nil {
				return err
			}

			key := s.digest(name)
			before := bytes.Clone(tree.bucket.Get(key))
			if bytes.Contains(before, []byte(name)) || bytes.Contains(before, bytes.Repeat([]byte{42}, KeySize)) {
				t.Fatal("並び順の索引へ平文の秘密を保存しています")
			}

			node, err := tree.read(key)
			if err != nil {
				return err
			}

			if err := tree.save(key, node); err != nil {
				return err
			}

			after := tree.bucket.Get(key)
			if bytes.Equal(before, after) || bytes.Equal(before[:KeySize], after[:KeySize]) {
				t.Fatal("ノード再保存でsalt・暗号文を再利用しました")
			}

			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestListIndexMutationRollbackは途中で別の木の認証に失敗しても、
// 先に変更した木・Entry・ゴミ箱・manifestをまとめて戻すことを検証する。
func TestListIndexMutationRollback(t *testing.T) {
	for _, operation := range []string{"create", "replace", "delete", "restore"} {
		t.Run(operation, func(t *testing.T) {
			s, _, _, _ := testStore(t, DefaultSettings())
			for _, name := range []string{"a", "b"} {
				if err := s.Put(name, "note", strings.NewReader("kept-"+name), false); err != nil {
					t.Fatal(err)
				}
			}

			if operation == "restore" {
				if err := s.Delete("a"); err != nil {
					t.Fatal(err)
				}
			}

			before := s.state
			var manifestBefore []byte
			var goodNode []byte
			var nameIndexBefore map[string][]byte
			if err := s.db.Update(func(tx *bolt.Tx) error {
				manifestBefore = bytes.Clone(tx.Bucket(stateBucket).Get(stateKey))
				nameIndexBefore = make(map[string][]byte)
				if err := tx.Bucket(nameOrderBucket).ForEach(func(k, v []byte) error {
					nameIndexBefore[string(k)] = bytes.Clone(v)
					return nil
				}); err != nil {
					return err
				}

				bucket := tx.Bucket(updatedOrderBucket)
				goodNode = bytes.Clone(bucket.Get(s.state.ListRoots[ListByUpdated]))
				bad := bytes.Clone(goodNode)
				bad[len(bad)-1] ^= 1
				return bucket.Put(s.state.ListRoots[ListByUpdated], bad)
			}); err != nil {
				t.Fatal(err)
			}

			var err error
			switch operation {
			case "create":
				err = s.Put("c", "note", strings.NewReader("new"), false)
			case "replace":
				err = s.Put("a", "note", strings.NewReader("new"), true)
			case "delete":
				err = s.Delete("a")
			case "restore":
				err = s.RestoreTrash("a")
			}

			if err == nil {
				t.Fatal("破損した索引を使って更新しました")
			}

			if s.state.Count != before.Count || s.state.Total != before.Total || s.state.TrashCount != before.TrashCount || s.state.TrashTotal != before.TrashTotal {
				t.Fatal("失敗した更新で使用量が変わりました")
			}

			for i := range before.ListRoots {
				if !bytes.Equal(before.ListRoots[i], s.state.ListRoots[i]) {
					t.Fatal("失敗した更新でセッションのルートが変わりました")
				}
			}

			if err := s.db.Update(func(tx *bolt.Tx) error {
				if !bytes.Equal(manifestBefore, tx.Bucket(stateBucket).Get(stateKey)) {
					t.Fatal("失敗した更新で管理情報が変わりました")
				}

				if err := tx.Bucket(nameOrderBucket).ForEach(func(k, v []byte) error {
					if !bytes.Equal(nameIndexBefore[string(k)], v) {
						t.Fatal("先に更新したNAME索引がロールバックされませんでした")
					}

					return nil
				}); err != nil {
					return err
				}

				return tx.Bucket(updatedOrderBucket).Put(s.state.ListRoots[ListByUpdated], goodNode)
			}); err != nil {
				t.Fatal(err)
			}

			if err := s.verifyListIndexes(); err != nil {
				t.Fatal("失敗した更新で一覧が壊れました", err)
			}

			if got := string(copyTestEntry(t, s, "b")); got != "kept-b" {
				t.Fatal("失敗した更新で既存本文が変わりました", got)
			}
		})
	}
}

// TestListIndexRejectsAuthenticatedInvalidNodesは正しい認証タグを持っていても、
// 自己参照・重複子・高さ矛盾を拒否することを検証する。
func TestListIndexRejectsAuthenticatedInvalidNodes(t *testing.T) {
	for _, kind := range []string{"self", "duplicate", "height"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _, _ := testStore(t, DefaultSettings())
			for _, name := range []string{"a", "b", "c"} {
				saveListTestEntry(t, s, name, time.Now().UTC())
			}

			if err := s.db.Update(func(tx *bolt.Tx) error {
				tree, err := s.newListTree(tx, ListByName)
				if err != nil {
					return err
				}

				root := s.state.ListRoots[ListByName]
				node, err := tree.read(root)
				if err != nil {
					return err
				}

				switch kind {
				case "self":
					node.Children[0] = root
				case "duplicate":
					node.Children[1] = node.Children[0]
				case "height":
					node.Height++
				}

				plain, err := json.Marshal(node)
				if err != nil {
					return err
				}
				defer clear(plain)

				// 通常の書込検証を通さず、認証だけが有効な不正ノードを試験用に作る。
				salt := bytes.Repeat([]byte{1}, KeySize)
				aead, err := tree.nodeCipher(root, salt)
				if err != nil {
					return err
				}

				nonce := make([]byte, nonceSize)
				rand.Read(nonce)
				salt = append(salt, aead.Seal(nonce, nonce, plain, tree.aad(root))...)
				return tree.bucket.Put(root, salt)
			}); err != nil {
				t.Fatal(err)
			}

			if err := s.ForEachOrdered(ListByName, false, func(Entry) error { return nil }); err == nil {
				t.Fatal("認証だけが有効な不正ノードを受理しました")
			}
		})
	}
}

// TestEmptyListIndexRejectsOrphansは0件の構築済みVaultに余分なレコードがあっても、
// 初回構築で上書きせず認証後の検査で拒否する。
func TestEmptyListIndexRejectsOrphans(t *testing.T) {
	for _, bucket := range [][]byte{entryBucket, nameOrderBucket, updatedOrderBucket} {
		t.Run(string(bucket), func(t *testing.T) {
			s, _, password, key := testStore(t, DefaultSettings())
			if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put(s.digest("extra"), []byte("extra")) }); err != nil {
				t.Fatal(err)
			}

			if err := s.Unlock(password, key); err == nil {
				t.Fatal("0件の管理情報と異なる余分なレコードを受理しました")
			}
		})
	}
}
