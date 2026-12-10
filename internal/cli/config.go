package cli

import (
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/vault"
)

// applyは現在値のうち明示された設定だけを置き換え、単位・上限と拡張のみの制約を検証する。
// 省略された項目を既定値で上書きしない。
func (c configOptions) apply(current vault.Settings) (vault.Settings, error) {
	values := initOptions{totalMiB: int(current.MaxTotalSize / vault.MiB), itemMiB: int(current.MaxItemSize / vault.MiB), maxEntries: current.MaxEntries, minPasswordLength: current.MinPasswordLength, cacheMinutes: current.CacheMinutes}

	for name := range c.fields {
		switch name {
		case "max-total-mib":
			values.totalMiB = c.values.totalMiB
		case "max-item-mib":
			values.itemMiB = c.values.itemMiB
		case "max-entries":
			values.maxEntries = c.values.maxEntries
		case "min-password-length":
			values.minPasswordLength = c.values.minPasswordLength
		case "cache-minutes":
			values.cacheMinutes = c.values.cacheMinutes
		}
	}

	next, err := values.settings()
	if err != nil {
		return vault.Settings{}, err
	}

	return next, next.ValidateExpansion(current)
}

// configureは設定表示・ウィザード・フラグ変更を扱い、要件拡張時は必要に応じて新パスワードを求める。
// 保存前に旧キャッシュを消去して以前の記憶時間の流用を防ぎ、消去できない場合は設定変更を中止する。
func configure(s *vault.Store, opts options, changes configOptions, password, key []byte, out, stderr io.Writer) error {
	current := s.Settings()
	if changes.show {
		return printSettings(out, current)
	}

	var next vault.Settings
	var err error
	if len(changes.fields) == 0 {
		if opts.passwordFile != "" {
			return errors.New("自動実行ではconfigに設定オプションまたは--showを指定してください")
		}

		next, err = terminalSettingsWizard(opts, current, true)
	} else {
		next, err = changes.apply(current)
	}

	if err != nil {
		return err
	}

	if next == current && opts.newPasswordFile == "" {
		return printSettings(out, current)
	}

	nextPassword := password
	if opts.newPasswordFile != "" || utf8.RuneCount(password) < next.MinPasswordLength {
		if opts.passwordFile != "" && opts.newPasswordFile == "" {
			return errors.New("最小文字数の拡張には、新しい要件を満たす--new-password-fileを指定してください")
		}

		nextPassword, err = readPasswordWithSettings(opts.newPasswordFile, "設定後の要件を満たす新しいパスワード: ", true, next)
		if err != nil {
			return err
		}
		defer clear(nextPassword)
	}

	// 記憶時間を短くした直後に、以前の期限のキャッシュが使われるのを防ぐ。
	cache, err := authcache.New(opts.dir, key)
	if err != nil {
		return err
	}

	if err := cache.Forget(); err != nil {
		return fmt.Errorf("設定変更前の認証キャッシュを消去できません: %w", err)
	}

	if err := s.ChangeSettings(next, nextPassword, key); err != nil {
		return err
	}

	rememberPassword(opts, key, nextPassword, next, stderr)
	return printSettings(out, next)
}
