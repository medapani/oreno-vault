package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"oreno-vault/internal/vault"
)

// TestBalseConfirmationはLF・CRLFで完了した小文字yesだけを許可し、
// 警告に対象パス・不可逆性・鍵とバックアップへの影響が含まれることを確認する。
func TestBalseConfirmation(t *testing.T) {
	for _, answer := range []string{"yes\n", "yes\r\n", "\n", "y\n", "YES\n", " yes\n", "yes \n", "yes", "", "yesplease\n"} {
		var warning bytes.Buffer
		err := readBalseConfirmation(strings.NewReader(answer), &warning, resetTargets{dir: "/test/store", key: "/test/key"})
		want := answer == "yes\n" || answer == "yes\r\n"
		if (err == nil) != want {
			t.Fatalf("確認入力 %q の扱いが違います: %v", answer, err)
		}

		for _, text := range []string{"危険", "/test/store", "/test/key", "バックアップ", "認証キャッシュ", "取り消せません"} {
			if !strings.Contains(warning.String(), text) {
				t.Fatalf("警告に %q がありません", text)
			}
		}
	}
}

// TestBalseOptionsはコマンドと共通フラグの全削除指定を受理し、
// 他コマンドとの混在や確認を迂回するyesフラグを拒否することを検証する。
func TestBalseOptions(t *testing.T) {
	for _, args := range [][]string{{"balse"}, {"--balse"}} {
		_, cmd, err := parse(args, io.Discard)
		if err != nil || cmd.name != "balse" {
			t.Fatalf("balseを指定できません: %v, %v", args, err)
		}
	}

	for _, args := range [][]string{{"balse", "--yes"}, {"--balse", "init"}, {"--balse", "--yes"}, {"balse", "extra"}} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("確認の迂回・曖昧な指定を受け付けました: %v", args)
		}
	}
}

// resetTestOptionsはテスト専用の保存先と鍵を全削除処理へ渡す設定を作り、実利用のVaultを対象にしない。
func resetTestOptions(c *testCLI) options {
	return options{dir: c.dir, keyFile: c.key}
}

// TestBalseDeletesOwnedFilesAndCanReinitializeはVault・本文・一時索引・指定鍵を削除し、
// 無関係なファイルを保持し、ロックを削除して再初期化できることを検証する。
func TestBalseDeletesOwnedFilesAndCanReinitialize(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("data", "note", "memo")
	temporary := filepath.Join(c.dir, ".ovault-"+strings.Repeat("a", 32)+".tmp")
	unrelated := filepath.Join(c.dir, "keep.txt")
	malformedTemporary := filepath.Join(c.dir, ".ovault-other.tmp")

	for _, path := range []string{temporary, unrelated, malformedTemporary} {
		if err := os.WriteFile(path, []byte("keep-or-remove"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	lockPath := filepath.Join(c.dir, ".ovault.lock")
	_, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}

	forgot := false
	err = resetVault(resetTestOptions(c), io.Discard, func(targets resetTargets) error {
		return readBalseConfirmation(strings.NewReader("yes\n"), io.Discard, targets)
	}, func() error { forgot = true; return nil })
	if err != nil || !forgot {
		t.Fatal("balseに失敗しました", err)
	}

	for _, path := range []string{filepath.Join(c.dir, "ovault.enc"), c.key, temporary} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("削除されていません: %s, %v", path, err)
		}
	}

	for _, path := range []string{unrelated, malformedTemporary, c.password} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("対象外のファイルが消えました", err)
		}
	}

	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatal("ロックファイルが削除されていません", err)
	}

	c.must("", "init")
	if _, err := c.run("", "get", "memo"); err == nil {
		t.Fatal("作り直したVaultに以前のデータがあります")
	}

	c.must("new", "note", "memo")
}

// TestBalseAbortPreservesDataAndKeyは確認中止やキャッシュ消去失敗ではデータと鍵を保持し、
// 確認前にキャッシュも消去しないことを検証する。
func TestBalseAbortPreservesDataAndKey(t *testing.T) {
	for _, reason := range []string{"cancel", "cache_failure", "key_replaced"} {
		t.Run(reason, func(t *testing.T) {
			c := newTestCLI(t)
			c.must("", "init")
			path := filepath.Join(c.dir, "ovault.enc")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			cacheCalled := false
			err = resetVault(resetTestOptions(c), io.Discard, func(targets resetTargets) error {
				if reason == "cancel" {
					return readBalseConfirmation(strings.NewReader("no\n"), io.Discard, targets)
				}

				if reason == "key_replaced" {
					if err := os.Rename(c.key, c.key+".old"); err != nil {
						return err
					}

					return os.WriteFile(c.key, []byte("replacement"), 0600)
				}

				return nil
			}, func() error {
				cacheCalled = true
				return errors.New("cache unavailable")
			})
			if err == nil {
				t.Fatal("中止条件で削除が成功しました")
			}

			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("中止時にデータが変わりました", err)
			}

			if _, err := os.Stat(c.key); err != nil {
				t.Fatal("中止時に鍵が消えました", err)
			}

			if reason != "cache_failure" && cacheCalled {
				t.Fatal("確認未完了でキャッシュを消去しました")
			}
		})
	}
}

// TestBalseRefusesConcurrentOperationは別のStoreが排他を保持している場合、
// 削除確認へ進む前に全削除を拒否することを検証する。
func TestBalseRefusesConcurrentOperation(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	s, err := vault.Open(c.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	confirmed := false
	err = resetVault(resetTestOptions(c), io.Discard, func(resetTargets) error { confirmed = true; return nil }, func() error { return nil })
	if err == nil || confirmed {
		t.Fatal("別プロセスの操作中に削除確認へ進みました")
	}
}

// TestBalseMissingOrDamagedFilesは索引の欠落・破損や初期化途中の状態でも、
// 認証を要さず全削除して作り直せることを検証する。
func TestBalseMissingOrDamagedFiles(t *testing.T) {
	for _, state := range []string{"no_store", "missing_key", "damaged_data_and_key"} {
		t.Run(state, func(t *testing.T) {
			c := newTestCLI(t)
			if state == "no_store" {
				if err := os.WriteFile(c.key, []byte("partial-key"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				c.must("", "init")
				if state == "missing_key" {
					if err := os.Remove(c.key); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(c.key, []byte("bad-key"), 0600); err != nil {
						t.Fatal(err)
					}

					if err := os.WriteFile(filepath.Join(c.dir, "ovault.enc"), []byte("bad-data"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}

			if err := resetVault(resetTestOptions(c), io.Discard, func(resetTargets) error { return nil }, func() error { return nil }); err != nil {
				t.Fatal("未完成・破損したVaultを削除できませんでした", err)
			}

			c.must("", "init")
		})
	}
}

// TestBalseRejectsUnsafeTargetsBeforeConfirmationは索引のシンボリックリンク、一時名のディレクトリ、
// 鍵のシンボリックリンクとハードリンクを確認前に拒否する。対象外の実体が変更されないことも確認する。
func TestBalseRejectsUnsafeTargetsBeforeConfirmation(t *testing.T) {
	for _, kind := range []string{"data_symlink", "temporary_directory", "key_symlink", "key_hardlink"} {
		t.Run(kind, func(t *testing.T) {
			c := newTestCLI(t)
			c.must("", "init")
			outside := filepath.Join(c.parent, "outside")
			if err := os.WriteFile(outside, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}

			var err error

			switch kind {
			case "data_symlink":
				path := filepath.Join(c.dir, "ovault.enc")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}

				err = os.Symlink(outside, path)
			case "temporary_directory":
				err = os.Mkdir(filepath.Join(c.dir, ".ovault-"+strings.Repeat("a", 32)+".tmp"), 0700)
			case "key_symlink":
				if err := os.Remove(c.key); err != nil {
					t.Fatal(err)
				}

				err = os.Symlink(outside, c.key)
			case "key_hardlink":
				err = os.Link(c.key, c.key+".copy")
			}

			if err != nil {
				t.Fatal(err)
			}

			confirmed, forgotten := false, false
			err = resetVault(resetTestOptions(c), io.Discard, func(resetTargets) error {
				confirmed = true
				return nil
			}, func() error {
				forgotten = true
				return nil
			})
			if err == nil || confirmed || forgotten {
				t.Fatalf("安全でない対象のまま削除へ進みました: %v", err)
			}

			data, err := os.ReadFile(outside)
			if err != nil || string(data) != "keep" {
				t.Fatal("対象外のファイルが変更されました", err)
			}
		})
	}
}

// TestBalseEscapesPathsInWarningはパスに含まれる改行・端末制御文字を引用表現で表示し、
// 警告文へそのまま埋め込まないことを検証する。
func TestBalseEscapesPathsInWarning(t *testing.T) {
	var warning bytes.Buffer
	targets := resetTargets{dir: "/store\nmisleading", key: "/key\x1b[2J"}
	if err := readBalseConfirmation(strings.NewReader("no\n"), &warning, targets); err == nil {
		t.Fatal("全削除の中止入力を受理しました")
	}
	if strings.Contains(warning.String(), targets.dir) || strings.Contains(warning.String(), targets.key) {
		t.Fatal("パス内の改行・制御文字がそのまま表示されました")
	}
}

// TestBalseRemovesEmptyInitializationDirectoriesは鍵フォルダもinitで新規作成し、
// 全削除後に保存先・鍵フォルダ・ロックが残らず、そのまま再初期化できることを検証する。
func TestBalseRemovesEmptyInitializationDirectories(t *testing.T) {
	c := newTestCLI(t)
	c.key = filepath.Join(c.parent, "keys", "personal.key")
	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
	c.must("", "init")
	c.must("body", "note", "memo")
	c.must("", "rm", "memo")

	if err := resetVault(resetTestOptions(c), io.Discard, func(resetTargets) error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{c.dir, filepath.Dir(c.key)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("初期化で作成したフォルダが残っています: %s: %v", path, err)
		}
	}

	if _, err := os.Stat(c.password); err != nil {
		t.Fatal("パスワードファイルが消えました", err)
	}

	c.must("", "init")
	c.must("new", "note", "memo")
}

// TestBalsePreservesOtherKeysは同じ鍵フォルダの別の鍵を消さず、空でないフォルダを残すことを検証する。
func TestBalsePreservesOtherKeys(t *testing.T) {
	c := newTestCLI(t)
	c.key = filepath.Join(c.parent, "keys", "personal.key")
	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
	c.must("", "init")
	other := filepath.Join(filepath.Dir(c.key), "other.key")
	if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := resetVault(resetTestOptions(c), io.Discard, func(resetTargets) error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}

	if data, err := os.ReadFile(other); err != nil || string(data) != "keep" {
		t.Fatal("別の鍵が変更されました", err)
	}
}

// TestResetDirectoryRejectsReplacementは確認前のフォルダが差し替わった場合に別の実体を削除しないことを検証する。
func TestResetDirectoryRejectsReplacement(t *testing.T) {
	parent := privateTestDir(t)
	path := filepath.Join(parent, "target")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	directory, err := prepareResetDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.root.Close()

	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	if err := directory.removeEmpty(); err == nil {
		t.Fatal("別の実体へ差し替わったフォルダを削除しました")
	}
}
