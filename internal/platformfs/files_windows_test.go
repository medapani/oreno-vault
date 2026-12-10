//go:build windows

package platformfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestWindowsPrivateCreationAndACLは非公開ファイル・ディレクトリの作成とACL検証を通し、
// 既存ファイル・ハードリンク・公開ACLを拒否することを確認する。WindowsでUnixモード復元を省略する動作も検証する。
func TestWindowsPrivateCreationAndACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "nested")
	if err := MkdirAllPrivate(path); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	directory, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()

	if err := ValidatePrivateDirectory(directory); err != nil {
		t.Fatal(err)
	}

	if err := RestoreDirectoryMode(directory, 0550); err != nil {
		t.Fatalf("Unixモードの復元でWindowsの読み取りハンドルを変更しました: %v", err)
	}

	file, err := CreatePrivate(filepath.Join(path, "secret"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := file.Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}

	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}

	file.Close()
	if _, err := CreatePrivate(filepath.Join(path, "secret")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("既存ファイルを拒否しません: %v", err)
	}

	if err := os.Link(filepath.Join(path, "secret"), filepath.Join(path, "hardlink")); err != nil {
		t.Fatal(err)
	}

	if file, err := OpenRootFile(root, "hardlink", os.O_RDONLY, true); err == nil {
		file.Close()
		t.Fatal("ハードリンクを許可しました")
	}

	os.Remove(filepath.Join(path, "hardlink"))
	// 読み取りだけの公開ACLでも、秘密情報ファイルでは許可しない。
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}

	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}

	file, err = openRelative(root, "secret", os.O_RDONLY, false, false, windows.WRITE_DAC)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if err := windows.SetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}

	if err := ValidateACL(file, true); err == nil {
		t.Fatal("公開ACLを許可しました")
	}
}

// TestWindowsRelativePathAndPublicationはローカルでない相対名や不正な出力名を拒否し、
// ディレクトリ公開時に既存名を置き換えないことを検証する。
func TestWindowsRelativePathAndPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := MkdirAllPrivate(path); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	for _, name := range []string{"../outside", "C:secret", "secret:stream", "NUL"} {
		if file, err := OpenRootFile(root, name, os.O_CREATE|os.O_EXCL, true); err == nil {
			file.Close()
			t.Fatalf("不正な名前を許可しました: %s", name)
		}
	}

	if err := MkdirPrivate(root, "staging"); err != nil {
		t.Fatal(err)
	}

	if err := MkdirPrivate(root, "existing"); err != nil {
		t.Fatal(err)
	}

	if err := RenameDirectoryExclusive(root, "staging", "existing"); err == nil {
		t.Fatal("既存フォルダを上書きしました")
	}

	if err := RenameDirectoryExclusive(root, "staging", "published"); err != nil {
		t.Fatal(err)
	}

	if _, err := root.Stat("published"); err != nil {
		t.Fatal(err)
	}
}
