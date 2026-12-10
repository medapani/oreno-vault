package vault

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// TestEncryptionRejectsWrongSecretsAndTamperingは同一平文でも暗号文が固定されないことと復号結果を確認し、
// 別パスワード・別鍵・改ざん・切り詰めを拒否することを検証する。
func TestEncryptionRejectsWrongSecretsAndTampering(t *testing.T) {
	password := []byte("abcdef")
	key := bytes.Repeat([]byte{42}, KeySize)
	plain := []byte("秘密のメモ")
	sealed, err := encrypt(plain, password, key)
	if err != nil {
		t.Fatal(err)
	}

	again, err := encrypt(plain, password, key)
	if err != nil || bytes.Equal(sealed, again) {
		t.Fatal("同じ内容の暗号文が再利用されています", err)
	}

	if !bytes.HasPrefix(sealed, []byte("OVAULT-MANIFEST\x00\x01")) {
		t.Fatal("保存形式v1の識別子がありません")
	}

	got, err := decrypt(sealed, password, key)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("復号結果が一致しません", err)
	}

	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	badHeader := bytes.Clone(sealed)
	badHeader[len(magic)] ^= 1

	for _, tc := range []struct {
		name                string
		data, password, key []byte
	}{
		{"wrong password", sealed, []byte("ghijkl"), key},
		{"wrong key", sealed, password, bytes.Repeat([]byte{43}, KeySize)},
		{"tampered ciphertext", tampered, password, key},
		{"tampered header", badHeader, password, key},
		{"truncated", sealed[:10], password, key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decrypt(tc.data, tc.password, tc.key); err == nil {
				t.Fatal("不正なデータの復号に成功しました")
			}
		})
	}
}

// TestUnsupportedManifestHeadersRejectedは異なる識別子や版番号が鍵導出より前に拒否されることを確認する。
// ヘッダー以外の長さは十分に取り、切り詰めによる拒否と区別する。
func TestUnsupportedManifestHeadersRejected(t *testing.T) {
	for _, header := range []string{
		"OTHER-MANIFEST!\x00\x01",
		"OVAULT-MANIFEST\x00\xff",
	} {
		data := append([]byte(header), make([]byte, saltSize+nonceSize+16)...)
		if _, err := decrypt(data, nil, nil); err == nil || !strings.Contains(err.Error(), "未対応の形式") {
			t.Fatalf("異なる識別子または版番号を形式検査で拒否しませんでした: %v", err)
		}
	}
}

// testStoreはテスト専用の非公開保存先を初期化し、既知の試験用秘密とStoreを返して終了時のクローズを登録する。
func testStore(t *testing.T, settings Settings) (*Store, string, []byte, []byte) {
	t.Helper()
	dir := settingsTestDir(t)
	s, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}

	password, key := []byte("password-long"), bytes.Repeat([]byte{42}, KeySize)
	if err := s.Initialize(settings, password, key); err != nil {
		s.Close()
		t.Fatal(err)
	}

	t.Cleanup(func() { s.Close() })
	return s, dir, password, key
}

// copyTestEntryは対象の登録情報を取得して最終認証まで本文を復号し、内容の比較用バイト列を返す。
func copyTestEntry(t *testing.T, s *Store, name string) []byte {
	t.Helper()
	entry, err := s.Entry(name)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := s.CopyTo(entry, &out); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

// TestStoreLockAndNonDestructiveInitializationは同時操作と再初期化を拒否し、
// 索引ファイルに登録名・本文などの平文秘密が直接現れないことを検証する。
func TestStoreLockAndNonDestructiveInitialization(t *testing.T) {
	s, dir, password, key := testStore(t, DefaultSettings())
	if other, err := Open(dir, false); err == nil {
		other.Close()
		t.Fatal("同時操作を許可しました")
	}

	if err := s.Put("private-name", "note", strings.NewReader("private-content"), false); err != nil {
		t.Fatal(err)
	}

	before, err := os.ReadFile(filepath.Join(dir, dataName))
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(before, []byte("private-name")) || bytes.Contains(before, []byte("private-content")) {
		t.Fatal("索引に平文の秘密情報があります")
	}

	if err := s.Initialize(DefaultSettings(), password, key); err == nil {
		t.Fatal("再初期化を許可しました")
	}

	if got := string(copyTestEntry(t, s, "private-name")); got != "private-content" {
		t.Fatal(got)
	}

	s.Close()
	s, err = Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Unlock(password, key); err != nil {
		t.Fatal(err)
	}

	if got := string(copyTestEntry(t, s, "private-name")); got != "private-content" {
		t.Fatal(got)
	}
}

// TestOnlyRequestedBodyIsReadは一覧で本文を開かず、取得時は対象の本文だけを読むことを確認する。
// 無関係な本文の欠落が別の登録の取得を妨げないことも検証する。
func TestOnlyRequestedBodyIsRead(t *testing.T) {
	s, dir, _, _ := testStore(t, DefaultSettings())

	for _, name := range []string{"first", "second"} {
		if err := s.Put(name, "file", strings.NewReader(name), false); err != nil {
			t.Fatal(err)
		}
	}

	second, err := s.Entry("second")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(second.Key)

	if err := os.Remove(filepath.Join(dir, objectPath(second.Object))); err != nil {
		t.Fatal(err)
	}

	count := 0
	if err := s.ForEach(func(Entry) error { count++; return nil }); err != nil || count != 2 {
		t.Fatal("一覧が本文を読み込んでいます", err)
	}

	if got := string(copyTestEntry(t, s, "first")); got != "first" {
		t.Fatal(got)
	}

	if err := s.CopyTo(second, io.Discard); err == nil {
		t.Fatal("存在しない本文を読めました")
	}
}

// TestEntryMetadataTamperingRejectedは保存済み索引値の暗号文を変更し、対象名の取得で改ざんを検出することを検証する。
func TestEntryMetadataTamperingRejected(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	if err := s.Put("memo", "note", strings.NewReader("secret"), false); err != nil {
		t.Fatal(err)
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(entryBucket)
		digest := s.digest("memo")
		value := bytes.Clone(bucket.Get(digest))
		value[len(value)-1] ^= 1
		return bucket.Put(digest, value)
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Entry("memo"); err == nil {
		t.Fatal("索引の改ざんを検出しませんでした")
	}
}

type failingInput struct{}

// Readは入力失敗を必ず返し、本文の途中でストリームが壊れる状態を試験へ注入する。
func (failingInput) Read([]byte) (int, error) { return 0, errors.New("input failed") }

// TestPutSizedChecksQuotaBeforeReadingは1件上限とゴミ箱込みの残り容量を読取前に確認し、
// 置換時は既存本文の容量を差し引いた結果で上限ちょうどの登録を許可することを検証する。
func TestPutSizedChecksQuotaBeforeReading(t *testing.T) {
	settings := DefaultSettings()
	settings.MaxItemSize, settings.MaxTotalSize = 2*MiB, 3*MiB
	s, _, _, _ := testStore(t, settings)

	if err := s.PutSized("too-large", "file", failingInput{}, 2*MiB+1, false); !errors.Is(err, errInputTooLarge) {
		t.Fatalf("読取前に1件上限を検出できませんでした: %v", err)
	}

	data := strings.Repeat("x", int(MiB+1))
	if err := s.Put("trash", "file", strings.NewReader(data), false); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("trash"); err != nil {
		t.Fatal(err)
	}

	if err := s.Put("keep", "file", strings.NewReader("old"), false); err != nil {
		t.Fatal(err)
	}

	remainingAfterReplace := 2*MiB - 1
	if err := s.PutSized("keep", "file", failingInput{}, remainingAfterReplace+1, true); !errors.Is(err, errInputTooLarge) {
		t.Fatalf("読取前にゴミ箱込みの上限を検出できませんでした: %v", err)
	}
	if got := string(copyTestEntry(t, s, "keep")); got != "old" {
		t.Fatalf("拒否した置換で既存本文が変わりました: %q", got)
	}

	replacement := strings.NewReader(strings.Repeat("y", int(remainingAfterReplace)))
	if err := s.PutSized("keep", "file", replacement, remainingAfterReplace, true); err != nil {
		t.Fatalf("置換で容量上限ちょうどの登録を拒否しました: %v", err)
	}
	if s.state.Total+s.state.TrashTotal != settings.MaxTotalSize {
		t.Fatal("置換後の合計使用量が上限と一致しません")
	}
}

// TestPutSizedEnforcesActualSizeは事前のサイズを超えて入力が増えた場合も、実際の容量超過を拒否して旧本文を維持することを検証する。
func TestPutSizedEnforcesActualSize(t *testing.T) {
	settings := DefaultSettings()
	settings.MaxItemSize = MiB
	s, _, _, _ := testStore(t, settings)
	if err := s.Put("keep", "file", strings.NewReader("old"), false); err != nil {
		t.Fatal(err)
	}

	in := strings.NewReader(strings.Repeat("x", int(MiB+1)))
	if err := s.PutSized("keep", "file", in, MiB, true); !errors.Is(err, errInputTooLarge) {
		t.Fatalf("読取中に実際の容量超過を検出できませんでした: %v", err)
	}
	if got := string(copyTestEntry(t, s, "keep")); got != "old" {
		t.Fatalf("容量を超えた置換で既存本文が変わりました: %q", got)
	}
}

// TestFailedStreamingReplaceKeepsOldDataは本文の一部を読み取った後に入力エラーが起きても、
// 置換前の登録と本文が維持されることを検証する。
func TestFailedStreamingReplaceKeepsOldData(t *testing.T) {
	s, _, _, _ := testStore(t, DefaultSettings())
	if err := s.Put("memo", "file", strings.NewReader("kept"), false); err != nil {
		t.Fatal(err)
	}

	in := io.MultiReader(strings.NewReader(strings.Repeat("x", chunkSize+1)), failingInput{})
	if err := s.Put("memo", "file", in, true); err == nil {
		t.Fatal("入力エラーを検出しませんでした")
	}

	if got := string(copyTestEntry(t, s, "memo")); got != "kept" {
		t.Fatal("失敗した置換でデータが変わりました", got)
	}
}

// TestStoreRejectsUnsafePermissionsAndSymlinkは公開権限の保存先やリンクを使う保存ファイルを拒否し、
// 安全性の検証を経ずにVaultを開かないことを確認する。
func TestStoreRejectsUnsafePermissionsAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX権限の検証。WindowsはACL専用テストを使用する")
	}

	dir := settingsTestDir(t)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}

	if s, err := Open(dir, false); err == nil {
		s.Close()
		t.Fatal("公開された保存先を許可しました")
	}

	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, filepath.Join(dir, dataName)); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Unlock([]byte("abcdef"), make([]byte, KeySize)); err == nil {
		t.Fatal("リンクを開きました")
	}
}

// TestValidationBoundariesはパスワードと登録名の範囲・UTF-8・制御文字・容量の境界を確認し、
// 不正値と上限超過を拒否することを検証する。
func TestValidationBoundaries(t *testing.T) {
	for _, password := range []string{"abcdef", "あいうえおか"} {
		if err := ValidatePassword([]byte(password)); err != nil {
			t.Fatal(err)
		}
	}

	for _, password := range [][]byte{[]byte("abcde"), []byte("あいうえお"), {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, bytes.Repeat([]byte("a"), 1025)} {
		if ValidatePassword(password) == nil {
			t.Fatal("不正なパスワードを許可しました")
		}
	}

	for _, name := range []string{"", "a\nb", "a\x1bb", "a\u202eb"} {
		if ValidateName(name) == nil {
			t.Fatal("不正な名前を許可しました")
		}
	}

	if _, err := ReadLimited(strings.NewReader("abcd"), 3); err == nil {
		t.Fatal("容量超過を許可しました")
	}
}
