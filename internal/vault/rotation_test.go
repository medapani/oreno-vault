package vault

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TestPasswordChangeRotatesIndexKeysInBatchesはバッチ境界を超える登録のパスワード更新でルート鍵・索引鍵が変わり、
// 全件を保持することを検証する。過去の鍵では変更後の新規索引値を復号できないことも確認する。
func TestPasswordChangeRotatesIndexKeysInBatches(t *testing.T) {
	s, _, _, key := testStore(t, DefaultSettings())
	oldRoot := bytes.Clone(s.state.RootKey)
	defer clear(oldRoot)

	oldCipher := s.records
	// 本文が存在しない索引を複数バッチ分用意し、本文を読まない更新も確認する。
	const count = 2050
	next := s.state
	next.Count = count
	next.ListVersion = 0
	sealed, err := s.sealState(next)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		for i := range count {
			entry := Entry{Name: fmt.Sprintf("entry-%04d", i), Kind: "file", Updated: time.Now().UTC(), Object: randomID(), Key: bytes.Repeat([]byte{1}, KeySize)}
			value, err := s.encodeEntry(entry)
			clear(entry.Key)
			if err != nil {
				return err
			}

			if err := tx.Bucket(entryBucket).Put(s.digest(entry.Name), value); err != nil {
				return err
			}
		}

		return tx.Bucket(stateBucket).Put(stateKey, sealed)
	}); err != nil {
		t.Fatal(err)
	}

	s.state = next
	if err := s.ChangeSettings(s.Settings(), []byte("new-password-long"), key); err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(oldRoot, s.state.RootKey) {
		t.Fatal("パスワード変更で索引鍵が更新されませんでした")
	}

	visited := 0
	if err := s.ForEach(func(Entry) error { visited++; return nil }); err != nil || visited != count {
		t.Fatal("バッチ更新で登録情報が失われました", err, visited)
	}

	if err := s.Put("future", "note", strings.NewReader("new secret"), false); err != nil {
		t.Fatal(err)
	}

	if err := s.db.View(func(tx *bolt.Tx) error {
		digest := s.digest("future")
		value := tx.Bucket(entryBucket).Get(digest)
		if _, err := oldCipher.Open(nil, value[:nonceSize], value[nonceSize:], digest); err == nil {
			t.Fatal("過去の索引鍵で将来の新規登録が復号できました")
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSettingsOnlyDoesNotRotateOrReadIndexはパスワードを変えない設定更新では索引鍵を維持し、
// 全索引の読込・再暗号化を行わないことを確認する。
func TestSettingsOnlyDoesNotRotateOrReadIndex(t *testing.T) {
	s, _, password, key := testStore(t, DefaultSettings())
	root := bytes.Clone(s.state.RootKey)
	defer clear(root)

	if err := s.Put("memo", "note", strings.NewReader("kept"), false); err != nil {
		t.Fatal(err)
	}

	// 索引の一部が壊れていても、記憶時間の変更は索引本文の全走査を必要としない。
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(entryBucket).Put(s.digest("memo"), []byte("damaged")) }); err != nil {
		t.Fatal(err)
	}

	settings := s.Settings()
	settings.CacheMinutes = 5
	if err := s.ChangeSettings(settings, password, key); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(root, s.state.RootKey) {
		t.Fatal("設定変更だけで索引鍵が更新されました")
	}
}
