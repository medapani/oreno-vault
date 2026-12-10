package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVaultBackupRestoreは独立した二世代を保存し、古い世代から通常登録とゴミ箱を復元できることを検証する。
func TestVaultBackupRestore(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("最初の本文", "note", "日記")
	c.must("ゴミ箱の本文", "note", "履歴")
	c.must("", "rm", "履歴")

	first := filepath.Join(c.parent, "backups 1")
	second := filepath.Join(c.parent, "backups 2")
	if _, err := c.run("", "backup", filepath.Join(c.dir, "nested")); err == nil {
		t.Fatal("Vault内へのバックアップを受理しました")
	}
	c.must("", "backup", first)
	c.must("更新した本文", "note", "--replace", "日記")
	c.must("", "backup", second)
	if _, err := c.run("", "backup", first); err == nil {
		t.Fatal("既存の世代を上書きしました")
	}

	files, err := os.ReadDir(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Name() != ".ovault-objects" || files[1].Name() != "ovault.enc" {
		t.Fatalf("バックアップに想定外のファイルがあります: %v", files)
	}
	restored := filepath.Join(c.parent, "restored")
	c.base[1] = first
	c.must("", "restore", restored)
	if _, err := c.run("", "restore", restored); err == nil {
		t.Fatal("既存の復元先を上書きしました")
	}

	c.base[1] = restored
	if got := c.must("", "verify", "--full"); !strings.Contains(got, "通常 1 件、ゴミ箱 1 件") {
		t.Fatalf("検証結果の件数が不正です: %q", got)
	}
	if got := c.must("", "get", "日記"); got != "最初の本文" {
		t.Fatalf("復元した本文が不正です: %q", got)
	}
	c.must("", "trash", "restore", "履歴")
	if got := c.must("", "get", "履歴"); got != "ゴミ箱の本文" {
		t.Fatalf("復元したゴミ箱の本文が不正です: %q", got)
	}
	c.base[1] = second
	if got := c.must("", "get", "日記"); got != "更新した本文" {
		t.Fatalf("新しい世代の本文が不正です: %q", got)
	}
}

// TestVaultVerifyAndCopyRejectDamageは同じサイズの改ざんと本文の欠落を区別し、
// 認証に失敗したバックアップや復元先を公開しないことを検証する。
func TestVaultVerifyAndCopyRejectDamage(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("本文", "note", "日記")
	backup := filepath.Join(c.parent, "backup")
	c.must("", "backup", backup)

	for _, name := range []string{"backup", "restore"} {
		t.Run(name, func(t *testing.T) {
			source := map[string]string{"backup": c.dir, "restore": backup}[name]
			bodies := filepath.Join(source, ".ovault-objects")
			files, err := os.ReadDir(bodies)
			if err != nil || len(files) != 1 {
				t.Fatalf("テスト本文が見つかりません: %v", err)
			}
			root, err := os.OpenRoot(bodies)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			filename := files[0].Name()
			data, err := root.ReadFile(filename)
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)-1] ^= 1
			if err := root.WriteFile(filename, data, 0600); err != nil {
				t.Fatal(err)
			}

			c.base[1] = source
			c.must("", "verify")
			if _, err := c.run("", "verify", "--full"); err == nil || !strings.Contains(err.Error(), "破損") {
				t.Fatalf("本文の破損を認証で検出しませんでした: %v", err)
			}
			destination := filepath.Join(c.parent, "failed-"+name)
			if _, err := c.run("", name, destination); err == nil {
				t.Fatal("改ざん済みの本文を保存しました")
			}
			if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("認証失敗後に出力先が残りました: %v", err)
			}
			entries, err := os.ReadDir(c.parent)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".ovault-copy-") {
					t.Fatalf("コピー失敗後に作業フォルダが残りました: %q", entry.Name())
				}
			}

			if err := root.Remove(filename); err != nil {
				t.Fatal(err)
			}
			if _, err := c.run("", "verify"); err == nil || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("本文の欠落を検出しませんでした: %v", err)
			}
		})
	}
}

// TestVaultBackupEmptyは本文フォルダが未作成の初期化直後でも、検証と世代保存ができることを確認する。
func TestVaultBackupEmpty(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("", "verify")
	backup := filepath.Join(c.parent, "empty")
	c.must("", "backup", backup)
	c.base[1] = backup
	c.must("", "verify", "--full")
}

// TestVaultBackupRejectsSourceAliasはパスの文字列でなく実体で元のVault内への出力を拒否することを確認する。
func TestVaultBackupRejectsSourceAlias(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")

	alias := filepath.Join(c.parent, "source-alias")
	if err := os.Symlink(c.dir, alias); err != nil {
		t.Skipf("テスト用のシンボリックリンクを作成できません: %v", err)
	}
	if _, err := c.run("", "backup", filepath.Join(alias, "generation")); err == nil || !strings.Contains(err.Error(), "Vaultフォルダの外") {
		t.Fatalf("元のVaultを指すリンク配下の出力を拒否しませんでした: %v", err)
	}
}
