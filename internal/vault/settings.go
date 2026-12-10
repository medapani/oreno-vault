package vault

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	MiB                 int64 = 1024 * 1024
	GiB                 int64 = 1024 * MiB
	TiB                 int64 = 1024 * GiB
	MaxPasswordBytes          = 1024
	MinPasswordChars          = 6
	MaxPasswordMinChars       = 256
	DefaultCacheMinutes       = 30
	MaxCacheMinutes           = 1440
	DefaultMaxEntries         = 10000
)

type Settings struct {
	MaxTotalSize      int64 `json:"max_total_size"`
	MaxItemSize       int64 `json:"max_item_size"`
	MaxEntries        int   `json:"max_entries"`
	MinPasswordLength int   `json:"min_password_length"`
	CacheMinutes      int   `json:"cache_minutes"`
}

// DefaultSettingsは新しいVaultや入力検証に使う既定の容量・件数・パスワード要件・記憶時間を返す。
func DefaultSettings() Settings {
	return Settings{MaxTotalSize: 100 * MiB, MaxItemSize: 10 * MiB, MaxEntries: DefaultMaxEntries, MinPasswordLength: MinPasswordChars, CacheMinutes: DefaultCacheMinutes}
}

// Validateは設定がシステム上限内か、容量がMiB単位か、1件上限が合計以下かを検証する。
// 件数・最小文字数・記憶時間も範囲外の値を拒否する。
func (s Settings) Validate() error {
	if s.MaxTotalSize < MiB || s.MaxTotalSize > MaxTotalSize || s.MaxTotalSize%MiB != 0 {
		return errors.New("合計容量は1〜1048576MiB（最大1TiB）の整数で指定してください")
	}

	if s.MaxItemSize < MiB || s.MaxItemSize > MaxItemSize || s.MaxItemSize%MiB != 0 || s.MaxItemSize > s.MaxTotalSize {
		return errors.New("1件の容量は1〜10240MiB（最大10GiB）の整数で、合計容量以下にしてください")
	}

	if s.MaxEntries < 1 || s.MaxEntries > MaxEntries {
		return fmt.Errorf("最大登録件数は1〜%d件で指定してください", MaxEntries)
	}

	if s.MinPasswordLength < MinPasswordChars || s.MinPasswordLength > MaxPasswordMinChars {
		return errors.New("パスワードの最小文字数は6〜256文字で指定してください")
	}

	if s.CacheMinutes < 0 || s.CacheMinutes > MaxCacheMinutes {
		return errors.New("パスワードの記憶時間は0〜1440分で指定してください（0で無効）")
	}

	return nil
}

// ValidateExpansionは設定自体の妥当性を確認し、容量・件数・最小文字数が現在値より小さくなる変更を拒否する。
// パスワード記憶時間だけは短縮や無効化を許可する。
func (s Settings) ValidateExpansion(previous Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}

	if s.MaxTotalSize < previous.MaxTotalSize || s.MaxItemSize < previous.MaxItemSize || s.MaxEntries < previous.MaxEntries || s.MinPasswordLength < previous.MinPasswordLength {
		return errors.New("容量・最大登録件数・パスワード最小文字数は拡張のみ可能です")
	}

	return nil
}

// ValidatePasswordは有効なUTF-8で最小文字数を満たし、最大1024バイト以内のパスワードかを検証する。
// 文字種や推測しやすさを評価する処理ではない。
func (s Settings) ValidatePassword(password []byte) error {
	if !utf8.Valid(password) || utf8.RuneCount(password) < s.MinPasswordLength {
		return fmt.Errorf("パスワードはUTF-8で%d文字以上にしてください", s.MinPasswordLength)
	}

	if len(password) > MaxPasswordBytes {
		return errors.New("パスワードは1024バイト以内にしてください")
	}

	return nil
}
