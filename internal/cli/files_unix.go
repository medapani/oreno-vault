//go:build darwin || linux

package cli

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openRegularFileは末端シンボリックリンクを追跡せず非ブロッキングで開き、ハンドルが通常ファイルか確認する。
// FIFOでの待機と末端リンク経由の意図しない読み取りを避け、祖先パスのリンクまでは拒否しない。
func openRegularFile(path string) (*os.File, error) {
	// FIFOによる待機と、末端シンボリックリンク経由の意図しない読み取りを防ぐ。
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("通常ファイルを指定してください（シンボリックリンク不可）")
	}

	return f, nil
}

// openArchiveFileは固定済み登録元の基点から末端リンクを追跡せず通常ファイルを開く。
// ディレクトリ走査で検査した名前がリンクや特殊ファイルへ変わっても、その実体を登録しない。
func openArchiveFile(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("アーカイブの登録元は通常ファイルにしてください（リンク・特殊ファイル不可）")
	}

	return f, nil
}

// validateExtractionParentは開いた親ディレクトリの所有者が自分またはrootか確認し、
// 他ユーザーへの書込権限がある場合はsticky bitを要求する。POSIXモードによる検証であり、
// 拡張ACLや同一ユーザーの攻撃を網羅するものではない。
func validateExtractionParent(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	var stat unix.Stat_t
	if err := unix.Fstat(int(directory.Fd()), &stat); err != nil {
		return err
	}

	// POSIX権限上で、一時フォルダ名を他ユーザーが差し替え可能な親を拒否する。
	if int64(stat.Uid) != int64(os.Geteuid()) && stat.Uid != 0 {
		return errors.New("展開先の親フォルダは自分または管理者が所有する場所を指定してください")
	}

	if stat.Mode&0022 != 0 && stat.Mode&unix.S_ISVTX == 0 {
		return errors.New("展開先の親フォルダは他ユーザーが書き込めない場所、またはsticky bitのある場所を指定してください")
	}

	return nil
}

// openPrivateFileは安全に開いた通常ファイルについて、
// 実効UIDとの所有者一致・他ユーザー向け権限の不在・単一リンクを確認する。
// キーファイルやパスワードファイルの流出とハードリンク経由の誤配置を防ぐ。
func openPrivateFile(path string) (*os.File, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}

	var stat unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &stat); err != nil {
		f.Close()
		return nil, err
	}

	// ハードリンク経由でVault内の鍵を指定する誤設定も拒否する。
	if stat.Mode&0077 != 0 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) {
		f.Close()
		return nil, errors.New("秘密情報ファイルは自分が所有する権限0600の通常ファイルにしてください（ハードリンク不可）")
	}

	return f, nil
}
