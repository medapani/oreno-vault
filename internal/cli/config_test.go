package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"oreno-vault/internal/vault"
)

// TestConfigExpansionAndCacheChangesは容量・件数・文字数要件の拡張と記憶時間の変更を検証し、
// 縮小や短い既存パスワードのままの要件拡張を拒否することを確認する。
func TestConfigExpansionAndCacheChanges(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("kept", "note", "memo")

	for _, minutes := range []string{"60", "5", "0", "30"} {
		c.must("", "config", "--cache-minutes", minutes)
		if got := c.must("", "config", "--show"); !strings.Contains(got, "記憶"+minutes+"分") {
			t.Fatal(got)
		}
	}

	c.must("", "config", "--max-total-mib", "1048576", "--max-item-mib", "10240", "--max-entries", "100000")

	if _, err := c.run("", "config", "--max-total-mib", "1048577"); err == nil || !strings.Contains(err.Error(), "1TiB") {
		t.Fatalf("1TiBを超える合計容量を拒否しませんでした: %v", err)
	}

	if _, err := c.run("", "config", "--max-entries", "100001"); err == nil || !strings.Contains(err.Error(), "1〜100000件") {
		t.Fatalf("10万件を超える登録上限を拒否しませんでした: %v", err)
	}

	if got := c.must("", "config", "--show"); !strings.Contains(got, "合計1048576MiB") || !strings.Contains(got, "最大100000件") {
		t.Fatalf("拡張した合計容量または登録上限が保存されていません: %s", got)
	}

	for _, args := range [][]string{{"--max-total-mib", "1048575"}, {"--max-item-mib", "10239"}, {"--max-entries", "99999"}} {
		if _, err := c.run("", append([]string{"config"}, args...)...); err == nil || !strings.Contains(err.Error(), "拡張のみ") {
			t.Fatalf("制限の縮小を許可しました: %v", err)
		}
	}

	if _, err := c.run("", "config", "--min-password-length", "12"); err == nil || !strings.Contains(err.Error(), "new-password-file") {
		t.Fatal("短い既存パスワードのまま最小文字数を増やしました", err)
	}

	next := filepath.Join(c.parent, "new-password")
	if err := os.WriteFile(next, []byte("new-password-long"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "--new-password-file", next, "config", "--min-password-length", "12")
	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", next}
	if _, err := c.run("", "config", "--min-password-length", "6"); err == nil || !strings.Contains(err.Error(), "拡張のみ") {
		t.Fatal("文字数要件の縮小を許可しました", err)
	}

	if got := c.must("", "get", "memo"); got != "kept" {
		t.Fatal(got)
	}
}

// TestRememberUsesConfiguredDurationAndCanDisableは設定された記憶時間がキャッシュへ渡り、
// 記憶無効時は補助プロセスを起動しないことを検証する。
func TestRememberUsesConfiguredDurationAndCanDisable(t *testing.T) {
	for _, minutes := range []int{5, 0} {
		c := newTestCLI(t)
		value := "5"
		if minutes == 0 {
			value = "0"
		}

		c.must("", "init", "--cache-minutes", value)
		key, err := loadKey(c.key)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)

		s, err := vault.Open(c.dir, false)
		if err != nil {
			t.Fatal(err)
		}

		cache := &testPasswordCache{}
		if minutes == 0 {
			cache.password = []byte("abcdef")
		}

		prompts := 0
		password, err := authenticate(s, key, cache, func() ([]byte, error) { prompts++; return []byte("abcdef"), nil }, io.Discard)
		clear(password)
		clear(cache.password)
		s.Close()
		if err != nil || prompts != 1 {
			t.Fatal(err, prompts)
		}

		if minutes == 0 {
			if cache.remembers != 0 || cache.forgets != 1 {
				t.Fatal("無効設定でも記憶を利用しました")
			}
		} else if cache.lifetime != 5*time.Minute {
			t.Fatal("設定時間が補助プロセスへ渡っていません", cache.lifetime)
		}
	}
}

// TestConfigWizardRejectsShrinkingは変更ウィザードでも現在値未満の容量などを拒否し、
// 拡張制約がフラグ指定だけに限定されないことを確認する。
func TestConfigWizardRejectsShrinking(t *testing.T) {
	settings := vault.DefaultSettings()
	settings.CacheMinutes = 60
	// 99MiB・1MiB・9999件・5文字は現在値未満のため、次の入力へ進まない。
	input := "99\n100\n1\n10\n9999\n10000\n5\n6\n0\ny\n"
	var out bytes.Buffer
	next, err := runSettingsWizard(strings.NewReader(input), &out, settings, true)
	if err != nil {
		t.Fatal(err)
	}

	want := settings
	want.CacheMinutes = 0
	if next != want {
		t.Fatalf("拡張制約が適用されていません: %+v", next)
	}
}
