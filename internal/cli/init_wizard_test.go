package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"oreno-vault/internal/vault"
)

// TestInitWizardはウィザードの既定値・指定値・不正入力の再試行・中止・入力終了を検証し、
// 承認した設定だけが返ることを確認する。
func TestInitWizard(t *testing.T) {
	for _, tc := range []struct {
		name, input                   string
		total, item, entries, minimum int
		cache                         int
		wantError                     bool
	}{
		{name: "defaults", input: "\n\n\n\n\n\n", total: 100, item: 10, entries: 10000, minimum: 6, cache: 30},
		{name: "maximum_entries", input: "\n\n100001\n100000\n\n\n\n", total: 100, item: 10, entries: 100000, minimum: 6, cache: 30},
		{name: "maximum_total", input: "1048576\n\n\n\n\n\n", total: 1048576, item: 10, entries: 10000, minimum: 6, cache: 30},
		{name: "custom", input: "20\n2\n50\n12\n60\ny\n", total: 20, item: 2, entries: 50, minimum: 12, cache: 60},
		{name: "item_default_fits_total", input: "2\n\n\n\n\n\n", total: 2, item: 2, entries: 10000, minimum: 6, cache: 30},
		{name: "retry_invalid", input: "0\n1048577\nabc\n20\n0\n10241\n2\n0\n50\n5\n257\n12\n30\nmaybe\ny\n", total: 20, item: 2, entries: 50, minimum: 12, cache: 30},
		{name: "cancel", input: "\n\n\n\n\nno\n", wantError: true},
		{name: "eof", input: "20\n", wantError: true},
		{name: "oversize_input", input: strings.Repeat("1", 129) + "\n", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			settings, err := runInitWizard(strings.NewReader(tc.input), &out, vault.DefaultSettings())
			if (err != nil) != tc.wantError {
				t.Fatalf("ウィザードの成否が違います: %v", err)
			}

			if tc.wantError {
				return
			}

			if settings.MaxTotalSize != int64(tc.total)*vault.MiB || settings.MaxItemSize != int64(tc.item)*vault.MiB || settings.MaxEntries != tc.entries || settings.MinPasswordLength != tc.minimum || settings.CacheMinutes != tc.cache {
				t.Fatalf("選択した設定と違います: %+v", settings)
			}
		})
	}
}

// TestConfiguredLimitsAcrossCommandsは初期化した容量・件数の制限が後続の登録へ適用され、
// 上限違反で既存データが変わらないことを検証する。
func TestConfiguredLimitsAcrossCommands(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init", "--max-total-mib", "1", "--max-item-mib", "1", "--max-entries", "2")
	c.must(strings.Repeat("a", 600*1024), "note", "first")
	if _, err := c.run(strings.Repeat("b", 600*1024), "note", "second"); err == nil || !strings.Contains(err.Error(), "合計上限1MiB") {
		t.Fatalf("合計容量が適用されていません: %v", err)
	}

	c.must("short", "note", "--replace", "first")
	c.must("second", "note", "second")
	if _, err := c.run("third", "note", "third"); err == nil || !strings.Contains(err.Error(), "最大2件") {
		t.Fatalf("登録件数が適用されていません: %v", err)
	}

	if _, err := c.run(strings.Repeat("x", int(vault.MiB)+1), "note", "--replace", "first"); err == nil || !strings.Contains(err.Error(), "1件上限1MiB") {
		t.Fatalf("1件の容量が適用されていません: %v", err)
	}

	if got := c.must("", "get", "first"); got != "short" {
		t.Fatal("失敗した保存によって既存データが変わりました")
	}
}

// TestConfiguredPasswordPolicyは初期化時とパスワード変更時の最小文字数を確認し、要件不足では鍵などのファイルを作らず、
// 既存データも変えないことを検証する。
func TestConfiguredPasswordPolicy(t *testing.T) {
	c := newTestCLI(t)
	if _, err := c.run("", "init", "--min-password-length", "12"); err == nil || !strings.Contains(err.Error(), "12文字以上") {
		t.Fatalf("初期パスワードの最小文字数が適用されていません: %v", err)
	}

	for _, path := range []string{c.key, filepath.Join(c.dir, "ovault.enc")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("要件未達でファイルが作成されました: %s: %v", path, err)
		}
	}

	if err := os.WriteFile(c.password, []byte("日本語でも文字数で確認する"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "init", "--min-password-length", "12")
	c.must("kept", "note", "memo")
	next := filepath.Join(c.parent, "next-password")
	if err := os.WriteFile(next, []byte("abcdef"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "--new-password-file", next, "passwd"); err == nil || !strings.Contains(err.Error(), "12文字以上") {
		t.Fatalf("パスワード変更で最小文字数が適用されていません: %v", err)
	}

	if got := c.must("", "get", "memo"); got != "kept" {
		t.Fatal("失敗した変更で既存データが変わりました")
	}

	if err := os.WriteFile(next, []byte("new-password-12"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "--new-password-file", next, "passwd")
	c.password = next
	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", next}
	c.must("", "get", "memo")
}

// TestInvalidInitializationOptionsは各設定の範囲外や容量関係の矛盾を初期化前に拒否することを検証する。
func TestInvalidInitializationOptions(t *testing.T) {
	for _, args := range [][]string{
		{"init", "--max-total-mib", "0"},
		{"init", "--max-total-mib", "1048577"},
		{"init", "--max-item-mib", "10241"},
		{"init", "--max-total-mib", "1", "--max-item-mib", "2"},
		{"init", "--max-entries", "0"},
		{"init", "--min-password-length", "5"},
		{"init", "--min-password-length", "257"},
		{"init", "--cache-minutes", "-1"},
		{"init", "--cache-minutes", "1441"},
		{"list", "--defaults"},
	} {
		if _, _, err := parse(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("不正な設定を受け付けました: %v", args)
		}
	}
}

// TestImplicitItemLimitFitsTotalは合計容量だけを小さく指定した場合、未指定の1件容量を合計以下へ補正することを確認する。
func TestImplicitItemLimitFitsTotal(t *testing.T) {
	_, cmd, err := parse([]string{"init", "--max-total-mib", "5"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}

	settings, err := cmd.init.settings()
	if err != nil || settings.MaxItemSize != 5*vault.MiB || settings.MaxTotalSize != 5*vault.MiB {
		t.Fatalf("未指定の1件容量が合計以下になっていません: %+v, %v", settings, err)
	}
}

// TestInitWizardItemCapacityRangeは1件10GiBのシステム上限と合計容量による入力上限を区別し、
// 理由・単位・不正入力への案内が表示されることを検証する。
func TestInitWizardItemCapacityRange(t *testing.T) {
	for _, tc := range []struct {
		total, maximum int
		label          string
	}{
		{total: 1024, maximum: 1024, label: "合計容量により上限1024MiB"},
		{total: 10240, maximum: 10240, label: "上限10GiB = 10240MiB"},
		{total: 102400, maximum: 10240, label: "上限10GiB = 10240MiB"},
		{total: 1048576, maximum: 10240, label: "上限10GiB = 10240MiB"},
	} {
		t.Run(fmt.Sprintf("total_%d", tc.total), func(t *testing.T) {
			// 上限を1MiB超える入力を拒否した後、実際の最大値を設定できることを確認する。
			input := fmt.Sprintf("%d\n%d\n%d\n\n\n\n\n", tc.total, tc.maximum+1, tc.maximum)
			var out bytes.Buffer
			settings, err := runInitWizard(strings.NewReader(input), &out, vault.DefaultSettings())
			if err != nil {
				t.Fatal(err)
			}

			if settings.MaxTotalSize != int64(tc.total)*vault.MiB || settings.MaxItemSize != int64(tc.maximum)*vault.MiB {
				t.Fatalf("容量上限が正しく設定されませんでした: %+v", settings)
			}

			for _, expected := range []string{
				"1件を10GiBにする場合、合計容量は10240MiB以上",
				tc.label,
				fmt.Sprintf("は1〜%dの整数で入力してください", tc.maximum),
			} {
				if !strings.Contains(out.String(), expected) {
					t.Fatalf("入力範囲の理由・単位・拒否の表示がありません: %q\n%s", expected, out.String())
				}
			}
		})
	}
}
