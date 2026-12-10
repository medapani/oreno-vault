package cli

import (
	"fmt"
	"io"
	"time"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/vault"
)

type passwordCache interface {
	Get() ([]byte, error)
	Remember([]byte, time.Duration) error
	Forget() error
}

// authenticateはキャッシュの平文を信用する前にVaultで認証し、認証失敗・記憶無効なら消去して入力へ切り替える。
// 入力したパスワードも認証成功後だけ記憶し、失敗時の平文は消去する。成功時に返す平文の寿命は呼び出し側が管理する。
func authenticate(s *vault.Store, key []byte, cache passwordCache, prompt func() ([]byte, error), stderr io.Writer) ([]byte, error) {
	if cache != nil {
		password, err := cache.Get()
		if err != nil {
			clear(password)
			password = nil
			warnCache(stderr, err)
		}

		if len(password) > 0 {
			if err := s.Unlock(password, key); err == nil && s.Settings().CacheMinutes > 0 {
				return password, nil
			}

			clear(password)
			if err := cache.Forget(); err != nil {
				warnCache(stderr, err)
			}
		}
	}

	password, err := prompt()
	if err != nil {
		clear(password)
		return nil, err
	}

	if err := s.Unlock(password, key); err != nil {
		clear(password)
		return nil, err
	}

	if cache != nil && s.Settings().CacheMinutes > 0 {
		if err := cache.Remember(password, time.Duration(s.Settings().CacheMinutes)*time.Minute); err != nil {
			warnCache(stderr, err)
		}
	}

	return password, nil
}

// rememberPasswordは対話認証で記憶が有効な場合だけ、Vaultの設定時間で補助プロセスへパスワードを渡す。
// ファイル指定やno-cacheでは記憶せず、キャッシュの失敗は保存操作の失敗と混同しないよう警告する。
func rememberPassword(opts options, key, password []byte, settings vault.Settings, stderr io.Writer) {
	if opts.noCache || opts.passwordFile != "" || opts.newPasswordFile != "" || settings.CacheMinutes == 0 {
		return
	}

	cache, err := authcache.New(opts.dir, key)
	if err == nil {
		err = cache.Remember(password, time.Duration(settings.CacheMinutes)*time.Minute)
	}

	if err != nil {
		warnCache(stderr, err)
	}
}

// warnCacheは認証キャッシュの問題を標準エラーへ通知し、パスワード入力で続行できることを伝える。
// パスワードの内容は出力しない。
func warnCache(stderr io.Writer, err error) {
	fmt.Fprintf(stderr, "ovault: 認証キャッシュを利用できません（パスワード入力で続行できます）: %v\n", err)
}
