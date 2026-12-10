package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	listIndexVersion = 1
	maxListDepth     = 64
)

// ListOrderは一覧の比較基準を表す。各基準で同値の場合も名前で順序を一意に決める。
type ListOrder uint8

const (
	ListByName ListOrder = iota
	ListByUpdated
)

var (
	nameOrderBucket    = []byte("list_name")
	updatedOrderBucket = []byte("list_updated")
)

// listNodeは暗号化したAVL木のリンクと高さだけを持ち、名前や時刻の平文索引を作らない。
type listNode struct {
	Children [2][]byte `json:"children"`
	Height   int       `json:"height"`
}

// listItemは比較に必要な情報だけを保持し、本文鍵や本文は保持しない。
type listItem struct {
	name    string
	updated time.Time
}

// listTreeは1つのトランザクション内で暗号化した一覧索引を操作する。
type listTree struct {
	store  *Store
	tx     *bolt.Tx
	bucket *bolt.Bucket
	order  ListOrder
}

// listIndexErrorは索引の欠落・不整合を検出したことを示し、不完全な順序を正常結果として扱わない。
func listIndexError() error {
	return errors.New("一覧索引の改ざんまたは不整合を検出しました")
}

// listBucketは比較基準に対応するバケット名を返し、未定義の基準は拒否する。
func listBucket(order ListOrder) ([]byte, error) {
	switch order {
	case ListByName:
		return nameOrderBucket, nil
	case ListByUpdated:
		return updatedOrderBucket, nil
	default:
		return nil, errors.New("一覧の並び順が不正です")
	}
}

// newListTreeは既存バケットだけを開き、破損した索引を暗黙に空の索引へ置き換えない。
func (s *Store) newListTree(tx *bolt.Tx, order ListOrder) (*listTree, error) {
	name, err := listBucket(order)
	if err != nil {
		return nil, err
	}

	bucket := tx.Bucket(name)
	if bucket == nil {
		return nil, listIndexError()
	}

	return &listTree{store: s, tx: tx, bucket: bucket, order: order}, nil
}

// aadは用途・比較基準・ノードのキーを認証へ結び付け、通常索引や別の木からの暗号文差し替えを拒否する。
func (t *listTree) aad(key []byte) []byte {
	context := []byte("vault/list-index/v1\x00")
	context = append(context, byte(t.order))
	return append(context, key...)
}

// readはノードを認証復号してリンク長・高さ・自己参照を検証する。空の参照だけを高さ0の部分木として扱う。
func (t *listTree) read(key []byte) (listNode, error) {
	if len(key) == 0 {
		return listNode{}, nil
	}

	value := t.bucket.Get(key)
	if len(key) != KeySize || len(value) < KeySize+nonceSize+16 || len(value) > maxRecordSize {
		return listNode{}, listIndexError()
	}

	aead, err := t.nodeCipher(key, value[:KeySize])
	if err != nil {
		return listNode{}, err
	}

	nonce := value[KeySize : KeySize+nonceSize]
	plain, err := aead.Open(nil, nonce, value[KeySize+nonceSize:], t.aad(key))
	if err != nil {
		return listNode{}, listIndexError()
	}
	defer clear(plain)

	var node listNode
	if err := json.Unmarshal(plain, &node); err != nil {
		return listNode{}, listIndexError()
	}

	if node.Height < 1 || node.Height > maxListDepth {
		return listNode{}, listIndexError()
	}

	for _, child := range node.Children {
		if len(child) != 0 && (len(child) != KeySize || bytes.Equal(child, key)) {
			return listNode{}, listIndexError()
		}
	}

	if len(node.Children[0]) != 0 && bytes.Equal(node.Children[0], node.Children[1]) {
		return listNode{}, listIndexError()
	}

	return node, nil
}

// heightsは両方の子を認証して高さを取得する。未検証の高さを使って木の回転を決めない。
func (t *listTree) heights(node listNode) ([2]int, error) {
	var heights [2]int
	for side, key := range node.Children {
		child, err := t.read(key)
		if err != nil {
			return heights, err
		}

		heights[side] = child.Height
	}

	return heights, nil
}

// saveは子の高さを再計算し、新しいnonceと専用AADでノードを暗号化する。
// 二重回転の途中だけ高さ差2を許可し、同じトランザクション内の外側の回転で平衡へ戻す。
func (t *listTree) save(key []byte, node listNode) error {
	heights, err := t.heights(node)
	if err != nil {
		return err
	}

	if heights[0]-heights[1] > 2 || heights[1]-heights[0] > 2 {
		return listIndexError()
	}

	node.Height = max(heights[0], heights[1]) + 1
	if node.Height > maxListDepth {
		return listIndexError()
	}

	plain, err := json.Marshal(node)
	if err != nil {
		return err
	}
	defer clear(plain)

	// 書込ごとに独立した派生鍵を使い、1つのGCM鍵に大量のノード更新を集約しない。
	value := make([]byte, KeySize, KeySize+nonceSize+len(plain)+16)
	rand.Read(value)
	aead, err := t.nodeCipher(key, value)
	if err != nil {
		return err
	}

	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	value = append(value, nonce...)
	value = aead.Seal(value, nonce, plain, t.aad(key))
	return t.bucket.Put(key, value)
}

// itemは元の登録情報を認証して比較項目だけを取り出し、本文鍵を直ちに消去する。
func (t *listTree) item(key []byte) (listItem, error) {
	entry, err := t.store.decodeEntry(key, t.tx.Bucket(entryBucket).Get(key))
	if err != nil {
		return listItem{}, err
	}
	defer clear(entry.Key)

	return listItem{name: entry.Name, updated: entry.Updated}, nil
}

// compareは名前のバイト昇順、または更新日時の降順・同時刻の名前昇順で比較する。
// ロケールや実行時の索引鍵に依存しない比較にして、同じデータの順序を一意に保つ。
func (t *listTree) compare(a, b listItem) int {
	if t.order == ListByUpdated {
		if comparison := b.updated.Compare(a.updated); comparison != 0 {
			return comparison
		}
	}

	return strings.Compare(a.name, b.name)
}

// rotateは左または右への回転を行い、参照先の本文情報を変更せず木の高さを維持する。
func (t *listTree) rotate(key []byte, node listNode, direction int) ([]byte, error) {
	pivotKey := node.Children[1-direction]
	if len(pivotKey) == 0 {
		return nil, listIndexError()
	}

	pivot, err := t.read(pivotKey)
	if err != nil {
		return nil, err
	}

	node.Children[1-direction] = pivot.Children[direction]
	if err := t.save(key, node); err != nil {
		return nil, err
	}

	pivot.Children[direction] = key
	if err := t.save(pivotKey, pivot); err != nil {
		return nil, err
	}

	return pivotKey, nil
}

// balanceは更新した部分木の高さを整え、必要な単回転または二重回転だけを行う。
func (t *listTree) balance(key []byte, node listNode) ([]byte, error) {
	heights, err := t.heights(node)
	if err != nil {
		return nil, err
	}

	difference := heights[0] - heights[1]
	if difference >= -1 && difference <= 1 {
		return key, t.save(key, node)
	}

	if difference < -2 || difference > 2 {
		return nil, listIndexError()
	}

	heavy := 0
	if difference < 0 {
		heavy = 1
	}

	child, err := t.read(node.Children[heavy])
	if err != nil {
		return nil, err
	}

	childHeights, err := t.heights(child)
	if err != nil {
		return nil, err
	}

	if childHeights[heavy] < childHeights[1-heavy] {
		node.Children[heavy], err = t.rotate(node.Children[heavy], child, heavy)
		if err != nil {
			return nil, err
		}
	}

	return t.rotate(key, node, 1-heavy)
}

// insertは比較経路だけを復号して追加し、深さ制限とAVLの平衡で全件保持や無限再帰を避ける。
func (t *listTree) insert(root, key []byte, item listItem, depth int) ([]byte, error) {
	if depth > maxListDepth {
		return nil, listIndexError()
	}

	if len(root) == 0 {
		return key, t.save(key, listNode{})
	}

	node, err := t.read(root)
	if err != nil {
		return nil, err
	}

	current, err := t.item(root)
	if err != nil {
		return nil, err
	}

	comparison := t.compare(item, current)
	if comparison == 0 || bytes.Equal(root, key) {
		return nil, listIndexError()
	}

	side := 0
	if comparison > 0 {
		side = 1
	}

	node.Children[side], err = t.insert(node.Children[side], key, item, depth+1)
	if err != nil {
		return nil, err
	}

	return t.balance(root, node)
}

// minimumは部分木の最小ノードを探す。深さ上限を使い、不正な循環参照で処理を止められないようにする。
func (t *listTree) minimum(root []byte, depth int) ([]byte, error) {
	for len(root) != 0 && depth <= maxListDepth {
		node, err := t.read(root)
		if err != nil {
			return nil, err
		}

		if len(node.Children[0]) == 0 {
			return root, nil
		}

		root = node.Children[0]
		depth++
	}

	return nil, listIndexError()
}

// removeは古い登録情報を比較に使って対象ノードを除き、残る部分木の平衡を戻す。
// 比較元のentriesを変更・削除する前に、同じトランザクション内で呼ぶ必要がある。
func (t *listTree) remove(root, key []byte, item listItem, depth int) ([]byte, error) {
	if len(root) == 0 || depth > maxListDepth {
		return nil, listIndexError()
	}

	node, err := t.read(root)
	if err != nil {
		return nil, err
	}

	current, err := t.item(root)
	if err != nil {
		return nil, err
	}

	comparison := t.compare(item, current)
	if comparison != 0 {
		side := 0
		if comparison > 0 {
			side = 1
		}

		node.Children[side], err = t.remove(node.Children[side], key, item, depth+1)
		if err != nil {
			return nil, err
		}

		return t.balance(root, node)
	}

	if !bytes.Equal(root, key) {
		return nil, listIndexError()
	}

	if len(node.Children[0]) == 0 || len(node.Children[1]) == 0 {
		if err := t.bucket.Delete(root); err != nil {
			return nil, err
		}

		if len(node.Children[0]) == 0 {
			return node.Children[1], nil
		}

		return node.Children[0], nil
	}

	successor, err := t.minimum(node.Children[1], depth+1)
	if err != nil {
		return nil, err
	}

	successorItem, err := t.item(successor)
	if err != nil {
		return nil, err
	}

	node.Children[1], err = t.remove(node.Children[1], successor, successorItem, depth+1)
	if err != nil {
		return nil, err
	}

	if err := t.bucket.Delete(root); err != nil {
		return nil, err
	}

	return t.balance(successor, node)
}

// nodeCipherは書込ごとの256bit saltと木・ノードの用途から専用AES-GCM鍵を導出する。
// 各派生鍵で暗号化する値を1つに分離し、暗号化失敗やDB rollback後もnonceカウンタの再利用を必要としない。
// saltの衝突可能性は確率的に抑える設計であり、数学的な一意性やメモリの完全消去は保証しない。
func (t *listTree) nodeCipher(key, salt []byte) (cipher.AEAD, error) {
	if len(key) != KeySize || len(salt) != KeySize || len(t.store.state.RootKey) != KeySize || t.order > ListByUpdated {
		return nil, listIndexError()
	}

	derived, err := hkdf.Key(sha256.New, t.store.state.RootKey, salt, string(t.aad(key)), KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

// validateListStateは認証済み管理情報の索引版とルート長を検証する。既存索引の構築前は版0・空のルートだけを認める。
func (m manifest) validateListState() error {
	if m.ListVersion != 0 && m.ListVersion != listIndexVersion {
		return errors.New("一覧索引の形式が未対応です")
	}

	for _, root := range m.ListRoots {
		if m.ListVersion == 0 || m.Count == 0 {
			if len(root) != 0 {
				return listIndexError()
			}
		} else if len(root) != KeySize {
			return listIndexError()
		}
	}

	return nil
}

// addListEntryは新規登録を両方の木へ追加し、更新時は変更されるUPDATED木だけを旧位置から移す。
// 比較に旧Entryを使うため、entriesの上書き前に呼び、変更後のルートは未確定manifestだけへ反映する。
func (s *Store) addListEntry(tx *bolt.Tx, next *manifest, entry Entry, previous *Entry) error {
	key := s.digest(entry.Name)
	item := listItem{name: entry.Name, updated: entry.Updated}
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		if previous != nil && order == ListByName {
			continue
		}

		tree, err := s.newListTree(tx, order)
		if err != nil {
			return err
		}

		root := next.ListRoots[order]
		if previous != nil {
			root, err = tree.remove(root, key, listItem{name: previous.Name, updated: previous.Updated}, 0)
			if err != nil {
				return err
			}
		}

		next.ListRoots[order], err = tree.insert(root, key, item, 0)
		if err != nil {
			return err
		}
	}

	return nil
}

// removeListEntryは元のEntryが読める間に両方の木から除去し、ゴミ箱移動と同じトランザクションで確定させる。
func (s *Store) removeListEntry(tx *bolt.Tx, next *manifest, entry Entry) error {
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		tree, err := s.newListTree(tx, order)
		if err != nil {
			return err
		}

		next.ListRoots[order], err = tree.remove(next.ListRoots[order], s.digest(entry.Name), listItem{name: entry.Name, updated: entry.Updated}, 0)
		if err != nil {
			return err
		}
	}

	return nil
}

// validateListBucketsはreadトランザクションで実キー数とネストを検査し、木から到達しない追加レコードも拒否する。
// Statsはページを走査するため、書込のたびに呼ばず一覧や索引構築完了時に使う。
func (s *Store) validateListBuckets(tx *bolt.Tx) error {
	for _, name := range [][]byte{entryBucket, nameOrderBucket, updatedOrderBucket} {
		bucket := tx.Bucket(name)
		if bucket == nil {
			return listIndexError()
		}

		stats := bucket.Stats()
		if stats.KeyN != s.state.Count || stats.BucketN != 1 {
			return listIndexError()
		}
	}

	return nil
}

// ForEachOrderedは暗号化したAVL木を順にたどり、全件を保持せず検証済みの登録情報を渡す。
// 逆順は木を逆方向へ走査する。同時刻の名前順を含む全比較を反転し、走査の単調性・件数・容量も照合する。
func (s *Store) ForEachOrdered(order ListOrder, reverse bool, visit func(Entry) error) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	if _, err := listBucket(order); err != nil {
		return err
	}

	return s.db.View(func(tx *bolt.Tx) error {
		if err := s.validateListBuckets(tx); err != nil {
			return err
		}

		tree, err := s.newListTree(tx, order)
		if err != nil {
			return err
		}

		count := 0
		var total int64
		var previous listItem
		err = tree.walk(s.state.ListRoots[order], reverse, 0, func(key []byte) error {
			entry, err := s.decodeEntry(key, tx.Bucket(entryBucket).Get(key))
			if err != nil {
				return err
			}
			defer clear(entry.Key)

			item := listItem{name: entry.Name, updated: entry.Updated}
			comparison := tree.compare(previous, item)
			if count > 0 && ((!reverse && comparison >= 0) || (reverse && comparison <= 0)) {
				return listIndexError()
			}

			count++
			total += entry.Size
			if count > s.state.Count || total > s.state.Total {
				return listIndexError()
			}

			previous = item
			return visit(entry)
		})
		if err != nil {
			return err
		}

		if count != s.state.Count || total != s.state.Total {
			return listIndexError()
		}

		return nil
	})
}

// walkは左右の走査方向だけで順序を切り替え、深さ上限により循環や破損した極端な木を拒否する。
func (t *listTree) walk(root []byte, reverse bool, depth int, visit func([]byte) error) error {
	if depth > maxListDepth {
		return listIndexError()
	}

	if len(root) == 0 {
		return nil
	}

	node, err := t.read(root)
	if err != nil {
		return err
	}

	heights, err := t.heights(node)
	if err != nil {
		return err
	}

	if heights[0]-heights[1] > 1 || heights[1]-heights[0] > 1 || node.Height != max(heights[0], heights[1])+1 {
		return listIndexError()
	}

	first := 0
	if reverse {
		first = 1
	}

	if err := t.walk(node.Children[first], reverse, depth+1, visit); err != nil {
		return err
	}

	if err := visit(root); err != nil {
		return err
	}

	return t.walk(node.Children[1-first], reverse, depth+1, visit)
}

// validateListLayoutは認証直後に版と必要なバケットを確認し、追加索引の欠損を初回構築と混同しない。
// 空のVaultでは孤立レコードも検査し、通常の非空Vaultでは一覧時に完全走査して照合する。
func validateListLayout(tx *bolt.Tx, state manifest) error {
	if state.ListVersion == 0 {
		return nil
	}

	for _, name := range [][]byte{entryBucket, nameOrderBucket, updatedOrderBucket} {
		bucket := tx.Bucket(name)
		if bucket == nil {
			return listIndexError()
		}

		if state.Count == 0 {
			stats := bucket.Stats()
			if stats.KeyN != 0 || stats.BucketN != 1 {
				return listIndexError()
			}
		}
	}

	return nil
}

// verifyListIndexesは公開前や鍵更新前に両基準を完全走査し、不完全な索引を正常として引き継がない。
func (s *Store) verifyListIndexes() error {
	for _, order := range []ListOrder{ListByName, ListByUpdated} {
		if err := s.ForEachOrdered(order, false, func(Entry) error { return nil }); err != nil {
			return err
		}
	}

	return nil
}
