//go:build windows

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"oreno-vault/internal/authcache"
)

// TestWindowsArchiveNamesはWindowsで不正な記号・予約名・末尾文字などを含むtarパスを拒否することを検証する。
func TestWindowsArchiveNames(t *testing.T) {
	for _, name := range []string{"project/NUL", "project/COM1.txt", "project/file:stream", "project/C:relative", "project/trailing.", "project/trailing ", "project/a?b"} {
		if err := validArchivePath(name); err == nil {
			t.Fatalf("Windowsで不正な名前を許可しました: %q", name)
		}
	}

	if err := validArchivePath("project/日本語.txt"); err != nil {
		t.Fatal(err)
	}
}

// TestWindowsPasswordFileDoesNotCreateCacheはパスワードファイルで認証した際に、
// その平文をWindowsの認証キャッシュへ新たに記憶しないことを検証する。
func TestWindowsPasswordFileDoesNotCreateCache(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("", "config", "--cache-minutes", "60")
	c.must("メモ", "note", "memo")
	key, err := loadKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	client, err := authcache.New(c.dir, key)
	if err != nil {
		t.Fatal(err)
	}

	password, err := client.Get()
	defer clear(password)

	if err != nil || len(password) != 0 {
		t.Fatalf("パスワードファイルを記憶しました: %v", err)
	}

	var output, warning bytes.Buffer
	if err := Run(append(c.base, "list"), strings.NewReader(""), &output, &warning, "test"); err != nil {
		t.Fatal(err)
	}

	if warning.Len() != 0 {
		t.Fatal(warning.String())
	}
}

// TestWindowsRejectsWritableExtractionParentは他ユーザーに書込許可のあるACLを持つ親では、
// 展開を開始せず拒否することを検証する。
func TestWindowsRejectsWritableExtractionParent(t *testing.T) {
	parent := privateTestDir(t)
	// 他ユーザーが名前を差し替えられるACLを与え、展開を開始する前の拒否を検証する。
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}

	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}

	called := false
	err = publishExtractedDirectory(filepath.Join(parent, "output"), func(*os.Root) (directoryAttributes, error) { called = true; return directoryAttributes{}, nil })
	if err == nil || called {
		t.Fatalf("他ユーザーが書き込める親で展開を開始しました: %v", err)
	}
}
