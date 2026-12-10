package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"oreno-vault/internal/platformfs"
)

// scaleIndexRowは生成時に必要な名前のHMACと通番だけを保持する。本文と登録情報は都度生成する。
type scaleIndexRow struct {
	digest [KeySize]byte
	rank   int
}

// scaleIndexNodeは通番順の平衡木を組み立てる間だけ子への参照と高さを保持する。
type scaleIndexNode struct {
	left, right, height int
}

// TestBuildScaleIndexは専用の非公開の親フォルダへ索引のみの測定用Vaultを新規作成する。
// 本文は意図的に作らず、通常登録の速度と本文I/Oを含む機能の測定対象から外す。
func TestBuildScaleIndex(t *testing.T) {
	parent := os.Getenv("OVAULT_SCALE_DIR")
	if parent == "" {
		t.Skip("OVAULT_SCALE_DIRを指定した場合のみ索引を生成します")
	}
	count, err := strconv.Atoi(os.Getenv("OVAULT_SCALE_COUNT"))
	if err != nil || count < 1 || count > MaxEntries {
		t.Fatalf("OVAULT_SCALE_COUNTに1〜%dを指定してください", MaxEntries)
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeScaleRoot(t, root) })

	directory, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	privateErr := platformfs.ValidatePrivateDirectory(directory)
	if closeErr := directory.Close(); privateErr != nil || closeErr != nil {
		t.Fatalf("非公開の測定用フォルダを指定してください: %v %v", privateErr, closeErr)
	}
	if err := platformfs.MkdirPrivate(root, "index"); err != nil {
		t.Fatal(err)
	}

	key := make([]byte, KeySize)
	rand.Read(key)
	pass := make([]byte, 32)
	rand.Read(pass)
	password := fmt.Appendf(nil, "%x", pass)
	writeScaleSecret(t, root, "key", key)
	writeScaleSecret(t, root, "password", password)

	s, err := Open(filepath.Join(parent, "index"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()

	settings := DefaultSettings()
	settings.MaxEntries = count
	if err := s.Initialize(settings, password, key); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	digests := make([][KeySize]byte, count+1)
	rows := make([]scaleIndexRow, count)
	for i := 1; i <= count; i++ {
		copy(digests[i][:], s.digest(scaleEntryName(i)))
		rows[i-1] = scaleIndexRow{digest: digests[i], rank: i}
	}
	slices.SortFunc(rows, func(a, b scaleIndexRow) int { return bytes.Compare(a.digest[:], b.digest[:]) })
	t.Logf("%d件のDBキーを準備: %s", count, time.Since(start))
	if err := s.writeScaleEntries(rows); err != nil {
		t.Fatal(err)
	}
	t.Logf("通常索引を作成: %s", time.Since(start))

	nodes := make([]scaleIndexNode, count+1)
	treeRoot := buildScaleTree(nodes, 1, count)
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		if err := s.writeScaleTree(rows, digests, nodes, order); err != nil {
			t.Fatal(err)
		}
		t.Logf("並び順索引 %d を作成: %s", order, time.Since(start))
	}

	s.state.Count = count
	s.state.ListRoots = [2][]byte{digests[treeRoot][:], digests[treeRoot][:]}
	sealed, err := s.sealState(s.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(stateBucket).Put(stateKey, sealed) }); err != nil {
		t.Fatal(err)
	}
	info, err := s.root.Stat(dataName)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("生成完了: %d件、%dバイト、%s", count, info.Size(), time.Since(start))
}

// writeScaleSecretは測定専用の認証情報を排他的に作成し、他のファイルを上書きしない。
func writeScaleSecret(t *testing.T, root *os.Root, name string, value []byte) {
	t.Helper()
	f, err := openStorageFile(root, name, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(value)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("測定用の認証情報を書き込めません: %v %v", writeErr, closeErr)
	}
}

// scaleEntryNameは通番順に文字列比較できる固定幅の登録名を作る。
func scaleEntryName(rank int) string { return fmt.Sprintf("entry-%08d", rank) }

// buildScaleTreeは通番順で整列済みの仮想列を半分ずつ分け、計測用の平衡木を作る。
func buildScaleTree(nodes []scaleIndexNode, first, last int) int {
	if first > last {
		return 0
	}
	root := first + (last-first)/2
	left := buildScaleTree(nodes, first, root-1)
	right := buildScaleTree(nodes, root+1, last)
	nodes[root] = scaleIndexNode{left: left, right: right, height: 1 + max(nodes[left].height, nodes[right].height)}
	return root
}

// writeScaleEntriesは実製品の索引暗号化を使い、本文を開かずに検査できる合成登録を保存する。
func (s *Store) writeScaleEntries(rows []scaleIndexRow) error {
	return s.writeScalePages(rows, entryBucket, func(_ *bolt.Tx, row scaleIndexRow) ([]byte, error) {
		rank := row.rank
		entry := Entry{
			Name: scaleEntryName(rank), Kind: "note",
			Updated: time.Unix(1700000000-int64(rank), 0).UTC(),
			Object:  fmt.Sprintf("%032x", rank), Key: make([]byte, KeySize),
		}
		return s.encodeEntry(entry)
	})
}

// writeScaleTreeは構築済みのリンクを実形式と同じsalt・nonce・AADで認証暗号化する。
func (s *Store) writeScaleTree(rows []scaleIndexRow, digests [][KeySize]byte, nodes []scaleIndexNode, order ListOrder) error {
	bucket, err := listBucket(order)
	if err != nil {
		return err
	}
	return s.writeScalePages(rows, bucket, func(tx *bolt.Tx, row scaleIndexRow) ([]byte, error) {
		link := nodes[row.rank]
		node := listNode{Height: link.height}
		if link.left != 0 {
			node.Children[0] = digests[link.left][:]
		}
		if link.right != 0 {
			node.Children[1] = digests[link.right][:]
		}
		tree := listTree{store: s, tx: tx, order: order}
		return encodeScaleNode(&tree, row.digest[:], node)
	})
}

// encodeScaleNodeは平衡木を先に作るため、通常の逐次挿入時の子読込を行わずノードを暗号化する。
func encodeScaleNode(tree *listTree, digest []byte, node listNode) ([]byte, error) {
	plain, err := json.Marshal(node)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	value := make([]byte, KeySize+nonceSize)
	rand.Read(value)
	aead, err := tree.nodeCipher(digest, value[:KeySize])
	if err != nil {
		return nil, err
	}
	return aead.Seal(value, value[KeySize:], plain, tree.aad(digest)), nil
}

// writeScalePagesはHMAC順で一定数ずつコミットし、合成データの生成時間とメモリを抑える。
func (s *Store) writeScalePages(rows []scaleIndexRow, name []byte, encode func(*bolt.Tx, scaleIndexRow) ([]byte, error)) error {
	for chunk := range slices.Chunk(rows, 16384) {
		if err := s.db.Update(func(tx *bolt.Tx) error {
			bucket := tx.Bucket(name)
			bucket.FillPercent = 0.85
			for _, row := range chunk {
				value, err := encode(tx, row)
				if err != nil {
					return err
				}
				if err := bucket.Put(row.digest[:], value); err != nil {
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

// closeScaleRootは測定用の基点を閉じ、失敗をテスト結果に反映する。
func closeScaleRoot(t testing.TB, root *os.Root) {
	t.Helper()
	if err := root.Close(); err != nil {
		t.Error(err)
	}
}

// BenchmarkScaleIndexLookupは認証済みセッションで一定間隔で選んだ通番の登録情報を引く。
// 計測に開錠や本文I/Oを含めない。連続したアクセスによるキャッシュの影響は含む。
func BenchmarkScaleIndexLookup(b *testing.B) {
	parent := os.Getenv("OVAULT_SCALE_DIR")
	if parent == "" {
		b.Skip("OVAULT_SCALE_DIRに生成済みの測定用フォルダを指定してください")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { closeScaleRoot(b, root) })

	key, err := root.ReadFile("key")
	if err != nil {
		b.Fatal(err)
	}
	defer clear(key)

	password, err := root.ReadFile("password")
	if err != nil {
		b.Fatal(err)
	}
	defer clear(password)

	s, err := Open(filepath.Join(parent, "index"), false)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	})
	if err := s.Unlock(password, key); err != nil {
		b.Fatal(err)
	}
	count := s.state.Count
	if count < 1 {
		b.Fatal("測定用の索引が空です")
	}

	rank := 0
	b.ReportAllocs()
	for b.Loop() {
		rank = (rank + 104729) % count
		entry, err := s.Entry(scaleEntryName(rank + 1))
		if err != nil {
			b.Fatal(err)
		}
		clear(entry.Key)
	}
}
