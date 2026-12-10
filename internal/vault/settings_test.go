package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"oreno-vault/internal/platformfs"
)

// TestSettingsValidationは設定の容量・件数・文字数の範囲と、パスワードの最小文字数を検証する。
func TestSettingsValidation(t *testing.T) {
	for _, mutate := range []func(*Settings){
		func(s *Settings) { s.MaxTotalSize = 0 },
		func(s *Settings) { s.MaxTotalSize = MaxTotalSize + MiB },
		func(s *Settings) { s.MaxTotalSize-- },
		func(s *Settings) { s.MaxItemSize = 0 },
		func(s *Settings) { s.MaxItemSize = MaxItemSize + MiB },
		func(s *Settings) { s.MaxTotalSize = MiB },
		func(s *Settings) { s.MaxEntries = 0 },
		func(s *Settings) { s.MaxEntries = MaxEntries + 1 },
		func(s *Settings) { s.MinPasswordLength = 5 },
		func(s *Settings) { s.MinPasswordLength = MaxPasswordMinChars + 1 },
	} {
		settings := DefaultSettings()
		mutate(&settings)
		if err := settings.Validate(); err == nil {
			t.Fatalf("不正な設定を受け付けました: %+v", settings)
		}
	}

	settings := DefaultSettings()
	settings.MinPasswordLength = 12
	if err := settings.ValidatePassword([]byte("日本語の文字数も正しく数える")); err != nil {
		t.Fatal(err)
	}

	if err := settings.ValidatePassword([]byte("日本語")); err == nil {
		t.Fatal("文字数不足のパスワードを許可しました")
	}
}

// TestSettingsPersistAndOnlyExpandは設定拡張とパスワード変更が再読込後も保存され、
// 本文を変更せず縮小と旧パスワードを拒否することを確認する。
func TestSettingsPersistAndOnlyExpand(t *testing.T) {
	settings := DefaultSettings()
	settings.MaxTotalSize = 2 * MiB
	settings.MaxItemSize = MiB
	settings.MaxEntries = 3
	settings.MinPasswordLength = 12
	s, dir, password, key := testStore(t, settings)
	if err := s.Put("memo", "note", strings.NewReader("kept"), false); err != nil {
		t.Fatal(err)
	}

	entry, err := s.Entry("memo")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(entry.Key)

	bodyBefore, err := os.ReadFile(filepath.Join(dir, objectPath(entry.Object)))
	if err != nil {
		t.Fatal(err)
	}

	expanded := settings
	expanded.MaxTotalSize = MaxTotalSize
	expanded.MaxItemSize = MaxItemSize
	expanded.MaxEntries = MaxEntries
	expanded.CacheMinutes = 0
	nextPassword := []byte("new-password-long")
	if err := s.ChangeSettings(expanded, nextPassword, key); err != nil {
		t.Fatal(err)
	}

	bodyAfter, err := os.ReadFile(filepath.Join(dir, objectPath(entry.Object)))
	if err != nil || !bytes.Equal(bodyBefore, bodyAfter) {
		t.Fatal("設定・パスワード変更で本文が書き直されました", err)
	}

	for _, change := range []func(*Settings){
		func(s *Settings) { s.MaxTotalSize-- }, func(s *Settings) { s.MaxItemSize-- }, func(s *Settings) { s.MaxEntries-- }, func(s *Settings) { s.MinPasswordLength-- },
	} {
		candidate := expanded
		change(&candidate)
		if err := s.ChangeSettings(candidate, nextPassword, key); err == nil {
			t.Fatal("設定の縮小を許可しました")
		}
	}

	s.Close()
	s, err = Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Unlock(password, key); err == nil {
		t.Fatal("変更前のパスワードが使えました")
	}

	if err := s.Unlock(nextPassword, key); err != nil {
		t.Fatal(err)
	}

	if s.Settings() != expanded {
		t.Fatal("設定が保存されていません", s.Settings())
	}

	if got := string(copyTestEntry(t, s, "memo")); got != "kept" {
		t.Fatal(got)
	}
}

// TestInvalidAuthenticatedSettingsRejectedは認証タグが正しくても内容の設定値が不正な管理情報を拒否し、
// 暗号文の認証だけで設定を信用しないことを検証する。
func TestInvalidAuthenticatedSettingsRejected(t *testing.T) {
	s, _, password, key := testStore(t, DefaultSettings())
	invalid := s.state
	invalid.Settings.MaxEntries = MaxEntries + 1
	sealed, err := s.sealState(invalid)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(stateBucket).Put(stateKey, sealed) }); err != nil {
		t.Fatal(err)
	}

	if err := s.Unlock(password, key); err == nil || !strings.Contains(err.Error(), "設定") {
		t.Fatal("不正な設定を読み込めました", err)
	}
}

// TestConfiguredMaximumsWithoutLargeAllocationは大容量の実データを確保せず、
// 1件10GiB・合計1TiB・最大件数や記憶時間の設定境界を検証する。実際の最大規模での性能試験ではない。
func TestConfiguredMaximumsWithoutLargeAllocation(t *testing.T) {
	settings := DefaultSettings()
	settings.MaxTotalSize = 1024 * GiB
	settings.MaxItemSize = 10 * GiB
	settings.MaxEntries = 100000
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}

	settings.MaxTotalSize += MiB
	if settings.Validate() == nil {
		t.Fatal("1TiB超過を許可しました")
	}

	settings = DefaultSettings()
	settings.CacheMinutes = -1
	if settings.Validate() == nil {
		t.Fatal("負の記憶時間を許可しました")
	}

	settings.CacheMinutes = MaxCacheMinutes + 1
	if settings.Validate() == nil {
		t.Fatal("記憶時間の上限超過を許可しました")
	}
}

// settingsTestDirはOSごとの秘密ディレクトリ条件を満たす一時保存先を作り、設定試験を実利用のVaultから分離する。
func settingsTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := platformfs.MkdirAllPrivate(dir); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	return dir
}
