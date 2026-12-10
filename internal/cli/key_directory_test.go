package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"oreno-vault/internal/platformfs"
)

// TestInitializationCreatesKeyDirectoryAndReportsPathsは鍵の不足する親を非公開で作成し、
// 作成場所と鍵の絶対パスを利用者へ案内することを確認する。
func TestInitializationCreatesKeyDirectoryAndReportsPaths(t *testing.T) {
	c := newTestCLI(t)
	c.key = filepath.Join(c.parent, "missing", "ovault-keys", "personal.key")
	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
	output := c.must("", "init")

	for _, expected := range []string{
		"キーファイルの保存フォルダを作成しました: " + fmt.Sprintf("%q", filepath.Dir(c.key)),
		"キーファイルを作成しました: " + fmt.Sprintf("%q", c.key),
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("作成場所の案内がありません: %s", output)
		}
	}

	for _, path := range []string{filepath.Dir(filepath.Dir(c.key)), filepath.Dir(c.key)} {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}

		err = platformfs.ValidatePrivateDirectory(file)
		file.Close()
		if err != nil {
			t.Fatalf("新規ディレクトリの権限が安全ではありません: %v", err)
		}
	}

	c.must("日本語メモ", "note", "memo")
	if got := c.must("", "get", "memo"); got != "日本語メモ" {
		t.Fatal(got)
	}
}

// TestInitializationReusesExistingKeyは既存鍵を変更せず再利用し、新規生成と誤って表示しないことを確認する。
func TestInitializationReusesExistingKey(t *testing.T) {
	c := newTestCLI(t)
	want := bytes.Repeat([]byte{42}, 32)
	if err := writeExclusive(c.key, want); err != nil {
		t.Fatal(err)
	}

	output := c.must("", "init")
	if !strings.Contains(output, "既存のキーファイルを使用しました: "+fmt.Sprintf("%q", c.key)) || strings.Contains(output, "作成しました:") {
		t.Fatal("既存の鍵を新規作成と表示しました", output)
	}

	got, err := os.ReadFile(c.key)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("既存の鍵が変更されました", err)
	}
}

// TestInvalidInitializationDoesNotCreateKeyDirectoryは設定・秘密の要件を満たさない初期化では、
// 鍵の親ディレクトリも作成しないことを検証する。
func TestInvalidInitializationDoesNotCreateKeyDirectory(t *testing.T) {
	for _, kind := range []string{"password", "inside_vault"} {
		t.Run(kind, func(t *testing.T) {
			c := newTestCLI(t)
			parent := filepath.Join(c.parent, "missing")
			args := []string{"init", "--min-password-length", "12"}
			if kind == "inside_vault" {
				parent = filepath.Join(c.dir, "missing")
				args = []string{"init"}
			}

			c.key = filepath.Join(parent, "personal.key")
			c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
			if _, err := c.run("", args...); err == nil {
				t.Fatal("不正な初期化を許可しました")
			}

			if _, err := os.Stat(parent); !os.IsNotExist(err) {
				t.Fatal("拒否した初期化で鍵の親を作成しました", err)
			}
		})
	}
}

// TestInitializationRejectsSymlinkAncestorsForMissingKeyDirectoryは未作成の鍵パスがリンク経由でVault内へ入る場合、
// ディレクトリ作成前に拒否することを検証する。
func TestInitializationRejectsSymlinkAncestorsForMissingKeyDirectory(t *testing.T) {
	for _, kind := range []string{"inside_vault", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			c := newTestCLI(t)
			if err := platformfs.MkdirAllPrivate(c.dir); err != nil {
				t.Fatal(err)
			}

			target := c.dir
			if kind == "dangling" {
				target = filepath.Join(c.parent, "absent")
			}

			alias := filepath.Join(c.parent, "alias")
			if err := os.Symlink(target, alias); err != nil {
				if os.IsPermission(err) {
					t.Skip("シンボリックリンク作成権限がありません")
				}

				t.Fatal(err)
			}

			c.key = filepath.Join(alias, "nested", "personal.key")
			c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
			if _, err := c.run("", "init"); err == nil {
				t.Fatal("安全でないリンク経由で鍵を作成しました")
			}

			if _, err := os.Stat(filepath.Join(target, "nested")); !os.IsNotExist(err) {
				t.Fatal("拒否した初期化でリンク先へディレクトリを作成しました", err)
			}
		})
	}
}

// TestInitializationNormalizesKeyPathBeforeValidationAndCreationはリンクと親参照を含む指定を正規化し、
// 検証・実際の生成先・表示先が一致してVault内へ鍵を作らないことを確認する。
func TestInitializationNormalizesKeyPathBeforeValidationAndCreation(t *testing.T) {
	c := newTestCLI(t)
	outside := filepath.Join(c.parent, "outside")
	deep := filepath.Join(c.dir, "deep")

	for _, directory := range []string{outside, deep} {
		if err := platformfs.MkdirAllPrivate(directory); err != nil {
			t.Fatal(err)
		}
	}

	alias := filepath.Join(outside, "link")
	if err := os.Symlink(deep, alias); err != nil {
		if os.IsPermission(err) {
			t.Skip("シンボリックリンク作成権限がありません")
		}

		t.Fatal(err)
	}

	// filepath.Joinはこの段階で「..」を除くため、実際のCLI入力と同じ未正規化パスを組み立てる。
	raw := alias + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + "personal.key"
	c.base = []string{"--dir", c.dir, "--key-file", raw, "--password-file", c.password}
	output := c.must("", "init")
	normalized := filepath.Clean(raw)
	if _, err := loadKey(normalized); err != nil {
		t.Fatalf("案内した保存先に鍵がありません: %v", err)
	}

	if !strings.Contains(output, fmt.Sprintf("%q", normalized)) {
		t.Fatal("実際の保存先を案内しませんでした", output)
	}

	if _, err := os.Stat(filepath.Join(c.dir, "nested")); !os.IsNotExist(err) {
		t.Fatal("Vault内にキーファイルを作成しました", err)
	}
}
