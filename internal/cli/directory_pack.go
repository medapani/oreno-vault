package cli

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"oreno-vault/internal/vault"
)

const maxArchiveDepth = 128

// registerDirectoryはVaultとの重複・登録元の種別と実体を検証し、非圧縮tarをパイプで生成しながら暗号化登録する。
// 平文tarや全件一覧を保存せず、登録が中断した場合も生成側を終了させて待ち合わせる。
func registerDirectory(s *vault.Store, cmd command, source string, progress *transferProgress) error {
	if err := rejectArchiveOverlap(source, s.Directory()); err != nil {
		return err
	}

	info, err := os.Lstat(source)
	if err != nil {
		return err
	}

	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("登録元はシンボリックリンクではないディレクトリを指定してください")
	}

	root, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer root.Close()

	if err := verifyArchiveDirectory(root, info); err != nil {
		return err
	}

	absolute, err := filepath.Abs(source)
	if err != nil {
		return err
	}

	name := filepath.Base(absolute)
	if err := validArchivePath(name); err != nil {
		return err
	}

	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := writeDirectoryTar(root, name, writer)
		writer.CloseWithError(err)
		done <- err
	}()
	putErr := s.Put(cmd.args[0], "directory", progress.reader(reader), cmd.replace)
	// 容量超過や重複登録で読込を止めても、生成側を必ず終了させる。
	reader.CloseWithError(putErr)
	packErr := <-done
	return errors.Join(putErr, packErr)
}

// rejectArchiveOverlapは登録元と保存先のリンクを解決して、同じ場所や互いを包含するディレクトリを拒否する。
// Vault自身の取り込みや更新中の暗号文を含む自己参照を避ける。
func rejectArchiveOverlap(source, storage string) error {
	a, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}

	b, err := filepath.EvalSymlinks(storage)
	if err != nil {
		return err
	}

	a, err = filepath.Abs(a)
	if err != nil {
		return err
	}

	b, err = filepath.Abs(b)
	if err != nil {
		return err
	}

	if !strings.EqualFold(filepath.VolumeName(a), filepath.VolumeName(b)) {
		return nil
	}

	for _, pair := range [][2]string{{a, b}, {b, a}} {
		relative, err := filepath.Rel(pair[0], pair[1])
		if err != nil {
			return err
		}

		if relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
			return errors.New("自己参照を防ぐため、登録元ディレクトリとVault保存先が重なる場合は登録できません")
		}
	}

	return nil
}

// writeDirectoryTarは登録元をPAX形式の非圧縮tarへ逐次書き込み、最後にtarの終端を出力する。
// 本文やツリー全体をメモリへためず、走査と終端書き込みの失敗をまとめて返す。
func writeDirectoryTar(root *os.Root, name string, out io.Writer) error {
	writer := tar.NewWriter(out)
	err := packDirectory(root, name, writer, 0)
	return errors.Join(err, writer.Close())
}

// packDirectoryはディレクトリを128件ずつ深さ制限付きで走査し、通常ファイルとディレクトリだけをtarへ書く。
// 子の実体と走査前後の属性を照合して変更を検出するが、ファイルシステムのスナップショットと同等の一貫性は保証しない。
func packDirectory(root *os.Root, prefix string, writer *tar.Writer, depth int) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	before, err := directory.Stat()
	if err != nil {
		return err
	}

	if err := writeTarHeader(writer, prefix+"/", before); err != nil {
		return err
	}

	for {
		entries, readErr := directory.ReadDir(128)

		for _, entry := range entries {
			if depth+1 > maxArchiveDepth {
				return fmt.Errorf("登録元の階層は%d段以内にしてください", maxArchiveDepth)
			}

			name := entry.Name()
			archiveName := prefix + "/" + name
			if err := validArchivePath(archiveName); err != nil {
				return err
			}

			info, err := root.Lstat(name)
			if err != nil {
				return err
			}

			switch {
			case info.IsDir():
				child, err := root.OpenRoot(name)
				if err != nil {
					return err
				}

				err = verifyArchiveDirectory(child, info)
				if err == nil {
					err = packDirectory(child, archiveName, writer, depth+1)
				}

				closeErr := child.Close()
				if err := errors.Join(err, closeErr); err != nil {
					return err
				}
			case info.Mode().IsRegular():
				if err := packRegularFile(root, name, archiveName, info, writer); err != nil {
					return err
				}
			default:
				return fmt.Errorf("登録元 %q は通常ファイル・ディレクトリではありません（リンク・特殊ファイル不可）", archiveName)
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}

		if readErr != nil {
			return readErr
		}
	}

	after, err := directory.Stat()
	if err != nil {
		return err
	}

	if !sameArchiveFile(before, after) {
		return fmt.Errorf("登録中にディレクトリ %q が変更されました", prefix)
	}

	return nil
}

// packRegularFileはリンクを避けて開いたファイルの実体と属性を予定情報に照合し、予定サイズだけをtarへ書く。
// 読み取り前後のハンドルと元の名前の実体を比較し、登録中の差し替えや属性変更を検出する。
func packRegularFile(root *os.Root, name, archiveName string, expected os.FileInfo, writer *tar.Writer) error {
	file, err := openArchiveFile(root, name)
	if err != nil {
		return err
	}
	defer file.Close()

	before, err := file.Stat()
	if err != nil {
		return err
	}

	if !sameArchiveFile(expected, before) {
		return fmt.Errorf("登録前にファイル %q が変更されました", archiveName)
	}

	if err := writeTarHeader(writer, archiveName, before); err != nil {
		return err
	}

	if _, err := io.CopyN(writer, file, before.Size()); err != nil {
		return fmt.Errorf("ファイル %q の読込に失敗しました: %w", archiveName, err)
	}

	after, err := file.Stat()
	if err != nil {
		return err
	}

	current, err := root.Lstat(name)
	if err != nil {
		return err
	}

	if !sameArchiveFile(before, after) || !sameArchiveFile(before, current) {
		return fmt.Errorf("登録中にファイル %q が変更されました", archiveName)
	}

	return nil
}

// writeTarHeaderは長い名前や大容量を扱えるPAXヘッダーへ、名前・通常権限・更新日時を保存する。
// UID・GID・所有者名・アクセス日時などを引き継がず、setuidなどの特殊権限も含めない。
func writeTarHeader(writer *tar.Writer, name string, info os.FileInfo) error {
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}

	// PAXで長いパス・10GiB級のファイルを扱い、所有者や特殊権限は持ち出さない。
	header.Name, header.Format = name, tar.FormatPAX
	header.Mode = int64(info.Mode().Perm())
	header.Uid, header.Gid = 0, 0
	header.Uname, header.Gname = "", ""
	header.AccessTime, header.ChangeTime = time.Time{}, time.Time{}
	return writer.WriteHeader(header)
}

// verifyArchiveDirectoryは保持したディレクトリハンドルの実体と属性を予定情報に照合し、
// 検査とオープンの間の差し替えを検出する。
func verifyArchiveDirectory(root *os.Root, expected os.FileInfo) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()

	actual, err := file.Stat()
	if err != nil {
		return err
	}

	if !actual.IsDir() || !sameArchiveFile(expected, actual) {
		return errors.New("登録元ディレクトリの実体が変更されました")
	}

	return nil
}

// sameArchiveFileは実体・モード・サイズ・更新日時が一致するか調べ、登録中の変更検出に使う。
// 内容ハッシュによる比較や変更の完全な検出を行うものではない。
func sameArchiveFile(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Mode() == after.Mode() && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

// validArchivePathは有効なUTF-8でpath.Cleanにより変化しないローカル相対名だけを許可し、
// 親参照・絶対パス・バックスラッシュ・制御文字などを拒否する。Windowsでは予約名や使用できない記号・末尾文字も制限し、
// 展開先外への書き込みを防ぐ検証の一部とする。
func validArchivePath(name string) error {
	if !filepath.IsLocal(filepath.FromSlash(name)) || name == "" || !utf8.ValidString(name) || strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) != name || name == "." {
		return fmt.Errorf("アーカイブ内のパス %q は使用できません", name)
	}

	for _, part := range strings.Split(name, "/") {
		if runtime.GOOS == "windows" && (strings.ContainsAny(part, `:<>"|?*`) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
			return fmt.Errorf("アーカイブ名にWindowsで使用できない文字があります: %q", name)
		}

		if part == ".." || part == "." || part == "" {
			return fmt.Errorf("アーカイブ内のパス %q は使用できません", name)
		}
	}

	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("アーカイブ内のパス %q に制御文字が含まれています", name)
		}
	}

	return nil
}
