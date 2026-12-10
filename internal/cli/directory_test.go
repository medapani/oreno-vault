package cli

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// newDirectoryCLIは通常・バイナリ・長い名前・空フォルダ・読み取り専用属性を含む一時ツリーとCLIを作り、
// 登録と復元の共通試験に使う。
func newDirectoryCLI(t *testing.T) (*testCLI, string) {
	t.Helper()
	c := newTestCLI(t)
	c.must("", "init")
	source := filepath.Join(c.parent, "source-project")
	if err := os.MkdirAll(filepath.Join(source, "nested", "empty"), 0750); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{"hello.txt": []byte("hello\n"), "nested/data.bin": {0, 1, 2, 255}, strings.Repeat("長", 70) + ".txt": []byte("PAX")} {
		// #nosec G306 -- 通常権限0640の復元を確認する非公開一時領域内の試験データで、実際の秘密は含めない。
		if err := os.WriteFile(filepath.Join(source, name), data, 0640); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Chmod(filepath.Join(source, "nested"), 0550); err != nil {
		t.Fatal(err)
	}

	modified := time.Unix(1700000000, 123456789)

	for _, name := range []string{"hello.txt", "nested/empty", "nested", "."} {
		if err := os.Chtimes(filepath.Join(source, name), modified, modified); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() { makeTestDirectoryWritable(t, source) })
	return c, source
}

// makeTestDirectoryWritableは試験で復元した読み取り専用ディレクトリを削除可能な権限へ戻し、
// 一時領域の後片付けを可能にする。
func makeTestDirectoryWritable(t *testing.T, name string) {
	t.Helper()
	if err := os.Chmod(name, 0700); err != nil {
		if !os.IsNotExist(err) {
			t.Error(err)
		}

		return
	}

	root, err := os.OpenRoot(name)
	if err != nil {
		t.Error(err)
		return
	}
	defer root.Close()

	if err := makeExtractionWritable(root); err != nil {
		t.Error(err)
	}
}

// assertNoExtractionTemporaryは失敗後に非公開の一時展開ディレクトリが残っていないことを確認する。
func assertNoExtractionTemporary(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".ovault-extract-") {
			t.Fatal("途中の展開先が残っています", entry.Name())
		}
	}
}

// TestDirectoryArchiveAndDirectExtractionはtar出力と直接展開の内容・属性・空フォルダ・PAX長名を検証し、
// 所有者情報の持ち出しと既存出力の上書きがないことを確認する。
func TestDirectoryArchiveAndDirectExtraction(t *testing.T) {
	c, source := newDirectoryCLI(t)
	c.must("", "add", "project", source)
	listing := c.must("", "list")
	fields := strings.Fields(listing)
	if len(fields) != 8 || fields[4] != "project" || fields[5] != "dir" {
		t.Fatal(listing)
	}

	if _, err := c.run("", "get", "project"); err == nil {
		t.Fatal("出力先なしでディレクトリを取り出しました")
	}

	archive := filepath.Join(c.parent, "project.tar")
	c.must("", "get", "--output", archive, "project")
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}

	reader := tar.NewReader(file)
	found := false

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		if header.Uid != 0 || header.Gid != 0 {
			t.Fatal("所有者IDを持ち出しています")
		}

		if header.Name == "source-project/hello.txt" {
			data, err := io.ReadAll(reader)
			if err != nil || string(data) != "hello\n" {
				t.Fatal(err)
			}

			found = true
		}
	}

	file.Close()
	if !found {
		t.Fatal("通常のtarとして取り出せませんでした")
	}

	output := filepath.Join(c.parent, "restored")
	c.must("", "get", "--output", output, "project")
	t.Cleanup(func() { makeTestDirectoryWritable(t, output) })

	for _, name := range []string{"hello.txt", "nested/data.bin", strings.Repeat("長", 70) + ".txt"} {
		want, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}

		got, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("内容が復元されません: %s: %v", name, err)
		}
	}

	for _, name := range []string{"hello.txt", "nested/empty", "nested", "."} {
		want, err := os.Stat(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}

		got, err := os.Stat(filepath.Join(output, name))
		if err != nil || (runtime.GOOS != "windows" && want.Mode().Perm() != got.Mode().Perm()) || !want.ModTime().Equal(got.ModTime()) {
			t.Fatalf("属性が復元されません: %s: %v", name, err)
		}
	}

	if _, err := c.run("", "get", "--output", output, "project"); err == nil {
		t.Fatal("既存ディレクトリを上書きしました")
	}

	if _, err := c.run("", "get", "--output", archive, "project"); err == nil {
		t.Fatal("既存tarを上書きしました")
	}

	assertNoExtractionTemporary(t, c.parent)
}

// TestDirectoryFailurePreservesPreviousRegistrationは重複名やリンクを含む不正な登録に失敗しても、
// 元のデータが変わらず暗号化途中の本文も残らないことを検証する。
func TestDirectoryFailurePreservesPreviousRegistration(t *testing.T) {
	c, source := newDirectoryCLI(t)
	c.must("", "add", "project", source)
	if _, err := c.run("", "add", "project", source); err == nil {
		t.Fatal("重複登録を拒否しませんでした")
	}

	target := filepath.Join(c.parent, "outside")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, filepath.Join(source, "link")); err != nil {
		if os.IsPermission(err) {
			t.Skip("シンボリックリンク作成権限がありません")
		}

		t.Fatal(err)
	}

	if _, err := c.run("", "add", "--replace", "project", source); err == nil {
		t.Fatal("リンクを含む登録を受け付けました")
	}

	output := filepath.Join(c.parent, "restored")
	c.must("", "get", "--output", output, "project")
	t.Cleanup(func() { makeTestDirectoryWritable(t, output) })
	if got, err := os.ReadFile(filepath.Join(output, "hello.txt")); err != nil || string(got) != "hello\n" {
		t.Fatal("失敗した登録で既存データが変わりました", err)
	}

	objects, err := os.ReadDir(filepath.Join(c.dir, ".ovault-objects"))
	if err != nil || len(objects) != 1 {
		t.Fatal("登録失敗で暗号化途中の本文が残りました", err)
	}
}

// TestDirectoryOverlapAndArchiveCapacityはVaultを包含する自己参照とtarヘッダー分を含む容量超過を拒否し、
// 不完全な登録を公開しないことを確認する。
func TestDirectoryOverlapAndArchiveCapacity(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init", "--max-total-mib", "1", "--max-item-mib", "1")
	if _, err := c.run("", "add", "self", c.parent); err == nil || !strings.Contains(err.Error(), "重なる") {
		t.Fatal("Vaultを含むディレクトリを登録しました", err)
	}

	source := filepath.Join(c.parent, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}

	file, err := os.Create(filepath.Join(source, "large"))
	if err != nil {
		t.Fatal(err)
	}

	if err := file.Truncate(1024 * 1024); err != nil {
		t.Fatal(err)
	}

	file.Close()
	if _, err := c.run("", "add", "too-large", source); err == nil {
		t.Fatal("tarヘッダー分の容量超過を検出しませんでした")
	}

	if _, err := c.run("", "get", "too-large"); err == nil {
		t.Fatal("失敗したディレクトリが登録されました")
	}
}

// TestDirectoryRejectsCorruptAuthenticatedEndは本文の認証済み終端を破損させ、
// tarの解析が済んでも認証失敗した出力を公開せず後片付けすることを検証する。
func TestDirectoryRejectsCorruptAuthenticatedEnd(t *testing.T) {
	c, source := newDirectoryCLI(t)
	c.must("", "add", "project", source)
	objects, err := os.ReadDir(filepath.Join(c.dir, ".ovault-objects"))
	if err != nil || len(objects) != 1 {
		t.Fatal(err)
	}

	file, err := os.OpenFile(filepath.Join(c.dir, ".ovault-objects", objects[0].Name()), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}

	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}

	var last [1]byte
	if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
		t.Fatal(err)
	}

	last[0] ^= 1
	if _, err := file.WriteAt(last[:], info.Size()-1); err != nil {
		t.Fatal(err)
	}

	file.Close()
	output := filepath.Join(c.parent, "output")
	if _, err := c.run("", "get", "--output", output, "project"); err == nil {
		t.Fatal("認証終端が壊れた本文を公開しました")
	}

	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("認証失敗で出力先が残っています", err)
	}

	assertNoExtractionTemporary(t, c.parent)
}

// TestExtractDirectoryRefusesExistingAndConcurrentDestinationsは既存出力と公開直前に作られた出力を拒否し、
// 空ディレクトリを含めて置き換えないことを検証する。
func TestExtractDirectoryRefusesExistingAndConcurrentDestinations(t *testing.T) {
	for _, kind := range []string{"directory", "file", "symlink", "late_directory", "late_empty_directory"} {
		t.Run(kind, func(t *testing.T) {
			parent := privateTestDir(t)
			destination := filepath.Join(parent, "output")

			switch kind {
			case "directory":
				if err := os.Mkdir(destination, 0700); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(destination, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(filepath.Join(parent, "missing"), destination); err != nil {
					if os.IsPermission(err) {
						t.Skip("シンボリックリンク作成権限がありません")
					}

					t.Fatal(err)
				}
			}

			called := false
			err := publishExtractedDirectory(destination, func(root *os.Root) (directoryAttributes, error) {
				called = true
				if err := root.WriteFile("new", []byte("new"), 0600); err != nil {
					return directoryAttributes{}, err
				}

				if err := os.Mkdir(destination, 0700); err != nil {
					return directoryAttributes{}, err
				}

				if kind == "late_directory" {
					if err := os.WriteFile(filepath.Join(destination, "keep"), []byte("keep"), 0600); err != nil {
						return directoryAttributes{}, err
					}
				}

				return directoryAttributes{mode: 0700, modified: time.Now()}, nil
			})
			if err == nil {
				t.Fatal("既存・競合する出力先を上書きしました")
			}

			if !strings.HasPrefix(kind, "late_") && called {
				t.Fatal("既存の出力先があるのに展開を開始しました")
			}

			if kind == "late_directory" {
				if data, err := os.ReadFile(filepath.Join(destination, "keep")); err != nil || string(data) != "keep" {
					t.Fatal("競合先を変更しました", err)
				}
			}

			if kind == "late_empty_directory" {
				entries, err := os.ReadDir(destination)
				if err != nil || len(entries) != 0 {
					t.Fatal("競合する空フォルダを置換しました", err)
				}
			}

			assertNoExtractionTemporary(t, parent)
		})
	}
}

// TestExtractRejectsUnsafeTarは親参照・絶対パス・リンク・特殊形式のtarを拒否することを検証する。
// 重複・不正順序・過大容量・スパース形式も拒否し、完成先を残さないことを確認する。
func TestExtractRejectsUnsafeTar(t *testing.T) {
	for _, kind := range []string{"parent", "absolute", "backslash", "outside_root", "symlink", "hardlink", "fifo", "duplicate", "oversize", "deep", "late_failure_readonly"} {
		t.Run(kind, func(t *testing.T) {
			var archive bytes.Buffer
			writer := tar.NewWriter(&archive)
			write := func(h *tar.Header, data string) {
				t.Helper()
				if err := writer.WriteHeader(h); err != nil {
					t.Fatal(err)
				}

				if data != "" {
					if _, err := io.WriteString(writer, data); err != nil {
						t.Fatal(err)
					}
				}
			}
			write(&tar.Header{Name: "project/", Typeflag: tar.TypeDir, Mode: 0750}, "")
			name := "project/file"
			flag := byte(tar.TypeReg)
			link := ""
			size := int64(0)

			switch kind {
			case "parent":
				name = "project/../escape"
			case "absolute":
				name = "/absolute"
			case "backslash":
				name = "project/a\\..\\escape"
			case "outside_root":
				name = "other/file"
			case "symlink":
				flag = tar.TypeSymlink
				link = "../outside"
			case "hardlink":
				flag = tar.TypeLink
				link = "../outside"
			case "fifo":
				flag = tar.TypeFifo
			case "duplicate":
				write(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600}, "")
			case "oversize":
				size = 1 << 30
			case "deep":
				name = "project/" + strings.Repeat("a/", maxArchiveDepth+1) + "file"
			case "late_failure_readonly":
				write(&tar.Header{Name: "project/readonly/", Typeflag: tar.TypeDir, Mode: 0000}, "")
				write(&tar.Header{Name: "project/sibling", Typeflag: tar.TypeReg, Mode: 0600}, "")
				name = "project/../escape"
			}

			write(&tar.Header{Name: name, Typeflag: flag, Linkname: link, Mode: 0600, Size: size}, "")
			writer.Close()
			parent := privateTestDir(t)
			output := filepath.Join(parent, "output")
			err := publishExtractedDirectory(output, func(root *os.Root) (directoryAttributes, error) {
				return extractDirectoryTar(bytes.NewReader(archive.Bytes()), root, int64(archive.Len()))
			})
			if err == nil {
				t.Fatal("危険なtarを展開しました")
			}

			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("失敗した出力先が残っています", err)
			}

			assertNoExtractionTemporary(t, parent)
		})
	}

	for _, header := range []*tar.Header{{Typeflag: tar.TypeGNUSparse}, {Typeflag: tar.TypeReg, PAXRecords: map[string]string{"GNU.sparse.major": "1"}}, {Typeflag: tar.TypeReg, PAXRecords: map[string]string{"SCHILY.filetype": "sparse"}}} {
		if err := validateTarHeader(header); err == nil {
			t.Fatal("スパース形式を拒否しませんでした")
		}
	}
}

// TestDirectoryRejectsUnsafeOutputParentは他ユーザーが一時名を差し替え可能な親では、
// 展開コールバックを始める前に拒否することを検証する。
func TestDirectoryRejectsUnsafeOutputParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX書き込み権限の検証。WindowsはACLテストを使用する")
	}

	parent := privateTestDir(t)
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0700); err != nil {
			t.Error(err)
		}
	})

	called := false
	err := publishExtractedDirectory(filepath.Join(parent, "output"), func(*os.Root) (directoryAttributes, error) { called = true; return directoryAttributes{}, nil })
	if err == nil || called {
		t.Fatal("他ユーザーが差替え可能な親で展開を開始しました", err)
	}

	assertNoExtractionTemporary(t, parent)
}

// TestEmptyDirectoryCountsAsOneRegistrationは空フォルダも1件として登録・復元され、件数上限を消費することを確認する。
func TestEmptyDirectoryCountsAsOneRegistration(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init", "--max-entries", "1")
	source := filepath.Join(c.parent, "empty-source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}

	c.must("", "add", "empty", source)
	output := filepath.Join(c.parent, "empty-output")
	c.must("", "get", "--output", output, "empty")
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 0 {
		t.Fatal("空ディレクトリを復元できませんでした", err)
	}

	if _, err := c.run("data", "note", "extra"); err == nil {
		t.Fatal("登録件数の上限を超えました")
	}
}

// TestExtractionCleanupKeepsReplacementNamespaceは一時名が別の実体へ差し替わっても、
// 保持した元のハンドル内だけを片付け、差し替え先を削除しないことを検証する。
func TestExtractionCleanupKeepsReplacementNamespace(t *testing.T) {
	parent := privateTestDir(t)
	output := filepath.Join(parent, "output")
	moved := filepath.Join(parent, "moved")
	replacement := ""
	err := publishExtractedDirectory(output, func(root *os.Root) (directoryAttributes, error) {
		if err := root.WriteFile("private", []byte("private"), 0600); err != nil {
			return directoryAttributes{}, err
		}

		entries, err := os.ReadDir(parent)
		if err != nil {
			return directoryAttributes{}, err
		}

		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".ovault-extract-") {
				replacement = filepath.Join(parent, entry.Name())
			}
		}

		if replacement == "" {
			return directoryAttributes{}, errors.New("temporary missing")
		}

		if err := os.Rename(replacement, moved); err != nil {
			return directoryAttributes{}, err
		}

		if err := os.Mkdir(replacement, 0700); err != nil {
			return directoryAttributes{}, err
		}

		if err := os.WriteFile(filepath.Join(replacement, "keep"), []byte("keep"), 0600); err != nil {
			return directoryAttributes{}, err
		}

		return directoryAttributes{}, errors.New("extraction failed")
	})
	if err == nil {
		t.Fatal("展開先の名前差替を検出しませんでした")
	}

	if got, err := os.ReadFile(filepath.Join(replacement, "keep")); err != nil || string(got) != "keep" {
		t.Fatal("差し替えられた別フォルダを変更しました", err)
	}

	entries, err := os.ReadDir(moved)
	if err != nil || len(entries) != 0 {
		t.Fatal("保持したFD内の平文を後片付けできませんでした", err)
	}
}

type archiveMutationWriter struct{ mutate func([]byte) error }

// Writeはtar書き込み時にテスト用の変更処理を呼び、登録中のファイル変更を決まったタイミングで再現する。
func (w archiveMutationWriter) Write(data []byte) (int, error) {
	if err := w.mutate(data); err != nil {
		return 0, err
	}

	return len(data), nil
}

// TestDirectoryDetectsSourceFileChangesは本文の出力時に登録元のファイル変更を注入し、
// 転送後の同一性・属性の再検査が異常を検出することを確認する。
func TestDirectoryDetectsSourceFileChanges(t *testing.T) {
	_, source := newDirectoryCLI(t)
	root, err := os.OpenRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	changed := false
	out := archiveMutationWriter{mutate: func(data []byte) error {
		if !changed && bytes.Equal(data, []byte("hello\n")) {
			changed = true
			return os.WriteFile(filepath.Join(source, "hello.txt"), []byte("changed content"), 0600)
		}

		return nil
	}}
	if err := writeDirectoryTar(root, "project", out); err == nil || !changed {
		t.Fatal("通常ファイルの変更を検出しませんでした", err)
	}
}
