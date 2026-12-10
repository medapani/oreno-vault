package cli

import (
	"archive/tar"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"oreno-vault/internal/platformfs"
)

type extractedDirectory struct {
	name     string
	file     *os.File
	mode     os.FileMode
	modified time.Time
}

type directoryAttributes struct {
	mode     os.FileMode
	modified time.Time
}

// exportDirectoryは出力先が.tarなら排他的なtar出力、それ以外なら復号と直接展開をパイプでつなぐ。直接展開では、
// 展開処理と本文の最終認証の両方が成功した場合だけ完成ディレクトリを公開する。
func exportDirectory(destination string, size int64, copyBody func(io.Writer) error) error {
	if destination == "" {
		return errors.New("ディレクトリの取り出しには--outputを指定してください")
	}

	if strings.EqualFold(filepath.Ext(destination), ".tar") {
		return writeExclusiveFrom(destination, copyBody)
	}

	return publishExtractedDirectory(destination, func(root *os.Root) (directoryAttributes, error) {
		reader, writer := io.Pipe()
		done := make(chan error, 1)
		go func() { err := copyBody(writer); writer.CloseWithError(err); done <- err }()
		attributes, extractErr := extractDirectoryTar(reader, root, size)
		reader.CloseWithError(extractErr)
		decryptErr := <-done
		return attributes, errors.Join(extractErr, decryptErr)
	})
}

// publishExtractedDirectoryは親の安全性を確認し、非公開の一時ディレクトリの実体を固定して展開する。
// 最終認証・同期・差し替え検査の成功後に排他的renameで公開し、既存出力を上書きしない。
// 公開前の失敗は保持ハンドル内だけを掃除し、公開後の失敗では完成データを残して報告する。
func publishExtractedDirectory(destination string, extract func(*os.Root) (directoryAttributes, error)) error {
	var attributes directoryAttributes
	return publishDirectory(destination, ".ovault-extract-", func(root *os.Root) error {
		var err error
		attributes, err = extract(root)
		return err
	}, func(root *os.Root) error {
		return finishRootDirectory(root, attributes)
	})
}

// publishDirectoryは非公開の一時ディレクトリを準備し、書き込みと同期が成功した場合だけ置換禁止で公開する。
func publishDirectory(destination, prefix string, populate, finish func(*os.Root) error) (result error) {
	absolute, err := filepath.Abs(destination)
	if err != nil {
		return err
	}

	parent, err := os.OpenRoot(filepath.Dir(absolute))
	if err != nil {
		return err
	}
	defer parent.Close()

	if err := validateExtractionParent(parent); err != nil {
		return err
	}

	name := filepath.Base(absolute)
	if _, err := parent.Lstat(name); err == nil {
		return fmt.Errorf("取り出し先 %q は既に存在します", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	temporary := prefix + rand.Text()
	if err := platformfs.MkdirPrivate(parent, temporary); err != nil {
		return err
	}

	published := false
	trusted := false
	var root *os.Root
	var identity os.FileInfo
	defer func() {
		if !published {
			var cleanupErr error
			if trusted {
				cleanupErr = cleanupExtraction(parent, temporary, root, identity)
			} else if identity != nil {
				cleanupErr = removeUnchangedDirectory(parent, temporary, identity)
			}

			if cleanupErr != nil {
				result = errors.Join(result, fmt.Errorf("作業フォルダ %q を削除できません: %w", filepath.Join(filepath.Dir(absolute), temporary), cleanupErr))
			}
		}

		if root != nil {
			result = errors.Join(result, root.Close())
		}
	}()

	identity, err = parent.Lstat(temporary)
	if err != nil {
		return err
	}

	if !identity.IsDir() {
		return errors.New("一時展開先の種類・権限が不正です")
	}

	root, err = parent.OpenRoot(temporary)
	if err != nil {
		return err
	}

	actual, err := root.Stat(".")
	if err != nil {
		return err
	}

	if !os.SameFile(identity, actual) {
		return errors.New("一時展開先が変更されました")
	}

	check, err := root.Open(".")
	if err != nil {
		return err
	}

	privateErr := platformfs.ValidatePrivateDirectory(check)
	check.Close()
	if privateErr != nil {
		return privateErr
	}

	if err := checkEmptyExtraction(root); err != nil {
		return err
	}

	trusted = true
	if err := populate(root); err != nil {
		return err
	}

	directory, err := root.Open(".")
	if err != nil {
		return err
	}

	if err := errors.Join(platformfs.SyncDirectory(directory), directory.Close()); err != nil {
		return err
	}

	current, err := parent.Lstat(temporary)
	if err != nil {
		return err
	}

	if !current.IsDir() || !os.SameFile(identity, current) {
		return errors.New("一時展開先が変更されたため、公開を中止しました")
	}

	if err := renameDirectoryExclusive(parent, temporary, name); err != nil {
		return fmt.Errorf("取り出し先 %q を作成できません（既存の出力先は上書きしません）: %w", destination, err)
	}

	published = true
	if finish != nil {
		if err := finish(root); err != nil {
			return fmt.Errorf("出力先 %q は公開済みですが属性・同期処理に失敗しました: %w", destination, err)
		}
	}

	directory, err = parent.Open(".")
	if err != nil {
		return fmt.Errorf("出力先 %q は公開済みですが親フォルダの同期に失敗しました: %w", destination, err)
	}
	defer directory.Close()

	if err := platformfs.SyncDirectory(directory); err != nil {
		return fmt.Errorf("出力先 %q は公開済みですが親フォルダの同期に失敗しました: %w", destination, err)
	}

	return nil
}

// extractDirectoryTarは単一ルート・親の順序・深さ・パス・種類・合計容量を検証しながらtarを展開する。
// リンク・スパース・重複した出力などを拒否し、本文の認証を終えるためtarのEOF後も読み切る。
// 未検証の平文は呼び出し側の非公開領域に限定する。
func extractDirectoryTar(in io.Reader, root *os.Root, budget int64) (attributes directoryAttributes, result error) {
	reader := tar.NewReader(in)
	first, err := reader.Next()
	if err != nil {
		return attributes, fmt.Errorf("ディレクトリのtarヘッダーを読めません: %w", err)
	}

	if err := validateTarHeader(first); err != nil {
		return attributes, err
	}

	top := strings.TrimSuffix(first.Name, "/")
	if first.Typeflag != tar.TypeDir || strings.Contains(top, "/") {
		return attributes, errors.New("ディレクトリのtarには先頭に1つのルートフォルダが必要です")
	}

	if err := validArchivePath(top); err != nil {
		return attributes, err
	}

	attributes = directoryAttributes{mode: os.FileMode(first.Mode & 0777), modified: first.ModTime}
	var stack []extractedDirectory
	defer func() {
		for _, dir := range stack {
			dir.file.Close()
		}
	}()

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return attributes, err
		}

		if err := validateTarHeader(header); err != nil {
			return attributes, err
		}

		archivePath := strings.TrimSuffix(header.Name, "/")
		if err := validArchivePath(archivePath); err != nil {
			return attributes, err
		}

		prefix := top + "/"
		if !strings.HasPrefix(archivePath, prefix) {
			return attributes, errors.New("tarのルートフォルダ外への展開を拒否しました")
		}

		relative := strings.TrimPrefix(archivePath, prefix)
		if len(strings.Split(relative, "/")) > maxArchiveDepth {
			return attributes, errors.New("tarの階層が深すぎます")
		}

		parent := path.Dir(relative)

		for len(stack) > 0 && stack[len(stack)-1].name != parent {
			last := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if err := finishDirectory(root, last); err != nil {
				return attributes, err
			}
		}

		if parent != "." && (len(stack) == 0 || stack[len(stack)-1].name != parent) {
			return attributes, errors.New("tarの親フォルダが未定義か、フォルダの並び順が不正です")
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(relative, 0700); err != nil {
				return attributes, err
			}

			file, err := root.Open(relative)
			if err != nil {
				return attributes, err
			}

			stack = append(stack, extractedDirectory{name: relative, file: file, mode: os.FileMode(header.Mode & 0777), modified: header.ModTime})
		case tar.TypeReg:
			// スパース形式や偽のサイズによる、アーカイブ容量以上の展開を防ぐ。
			if header.Size > budget {
				return attributes, errors.New("展開するファイルの合計容量が登録済みアーカイブの容量を超えています")
			}

			budget -= header.Size
			if err := extractRegularFile(root, relative, header, reader); err != nil {
				return attributes, err
			}
		}
	}

	for len(stack) > 0 {
		last := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if err := finishDirectory(root, last); err != nil {
			return attributes, err
		}
	}

	// tarのEOFだけではAEADの終端は未検証。最後まで読み、ゼロ以外の追記も拒否する。
	if err := drainTarPadding(in); err != nil {
		return attributes, err
	}

	return attributes, nil
}

// validateTarHeaderは通常ファイルと容量ゼロのディレクトリだけを許可し、
// リンク・特殊形式・スパース指定・負の容量を拒否する。パスと合計容量の検証は展開ループ側で行う。
func validateTarHeader(header *tar.Header) error {
	if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg {
		return fmt.Errorf("tar内のリンク・特殊形式は展開できません: %q", header.Name)
	}

	for key := range header.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") || key == "SCHILY.filetype" && header.PAXRecords[key] == "sparse" {
			return errors.New("スパース形式のtarは展開できません")
		}
	}

	if header.Size < 0 || header.Typeflag == tar.TypeDir && header.Size != 0 {
		return errors.New("tar内のファイル容量が不正です")
	}

	return nil
}

// extractRegularFileは固定した展開先内に通常ファイルを排他的に作り、ヘッダーで検証済みのサイズだけを書き込む。
// 更新日時と通常権限を復元して同期し、コピー・属性・同期・クローズの失敗をまとめて返す。
func extractRegularFile(root *os.Root, name string, header *tar.Header, in io.Reader) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}

	_, copyErr := io.CopyN(file, in, header.Size)
	timeErr := root.Chtimes(name, header.ModTime, header.ModTime)
	modeErr := file.Chmod(os.FileMode(header.Mode & 0777))
	syncErr := file.Sync()
	return errors.Join(copyErr, timeErr, modeErr, syncErr, file.Close())
}

// finishDirectoryは子の展開が終わったディレクトリへ更新日時と通常権限を戻し、同期して保持ハンドルを閉じる。
// 書き込み不可の属性を早期適用して後続の展開を妨げないよう、後処理として呼ぶ。
func finishDirectory(root *os.Root, dir extractedDirectory) error {
	timeErr := root.Chtimes(dir.name, dir.modified, dir.modified)
	modeErr := platformfs.RestoreDirectoryMode(dir.file, dir.mode)
	syncErr := platformfs.SyncDirectory(dir.file)
	return errors.Join(timeErr, modeErr, syncErr, dir.file.Close())
}

// finishRootDirectoryは公開したルートに元の更新日時と通常権限を適用し、OS別のディレクトリ同期を行う。
// 非公開の作業中はルートへのアクセス制限を維持し、公開後に属性を戻す。
func finishRootDirectory(root *os.Root, attributes directoryAttributes) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()

	timeErr := root.Chtimes(".", attributes.modified, attributes.modified)
	modeErr := platformfs.RestoreDirectoryMode(file, attributes.mode)
	return errors.Join(timeErr, modeErr, platformfs.SyncDirectory(file))
}

// drainTarPaddingはtar終端後のゼロ埋めを上限付きバッファで読み切り、非ゼロの追記や復号側の最終認証失敗を検出する。
// tarのEOFだけで本文の認証完了と判断しない。
func drainTarPadding(in io.Reader) error {
	buffer := make([]byte, 32*1024)
	defer clear(buffer)

	for {
		n, err := in.Read(buffer)

		for _, b := range buffer[:n] {
			if b != 0 {
				return errors.New("tarの終端後に不正なデータがあります")
			}
		}

		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return err
		}
	}
}

// cleanupExtractionは保持した一時ディレクトリ内を削除可能な権限へ戻し、そのハンドル内の項目だけを片付ける。
// 最後に親の名前と元の実体を照合して削除し、差し替えられた別ディレクトリを巻き込まない。
func cleanupExtraction(parent *os.Root, name string, root *os.Root, identity os.FileInfo) error {
	// パスを開き直さず保持済みFD内だけを掃除し、名前が差し替わっても他を消さない。
	if err := makeExtractionWritable(root); err != nil {
		return err
	}

	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	for {
		entries, readErr := directory.ReadDir(128)

		for _, entry := range entries {
			if err := root.RemoveAll(entry.Name()); err != nil {
				return err
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}

		if readErr != nil {
			return readErr
		}
	}

	return removeUnchangedDirectory(parent, name, identity)
}

// checkEmptyExtractionは開いた一時ディレクトリから1件だけ確認し、
// 既存の内容を含む場所へ展開しないよう空であることを検証する。
func checkEmptyExtraction(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	entries, err := directory.ReadDir(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}

	if len(entries) != 0 {
		return errors.New("一時展開先が空ではありません")
	}

	return nil
}

// removeUnchangedDirectoryは親が指す名前の実体が作成時の一時ディレクトリと一致する場合だけ、その名前を削除する。
// 異なる実体を見つけた場合は誤削除を避けて失敗させる。
func removeUnchangedDirectory(parent *os.Root, name string, identity os.FileInfo) error {
	current, err := parent.Lstat(name)
	if err != nil {
		return err
	}

	if !current.IsDir() || !os.SameFile(current, identity) {
		return errors.New("一時展開先が変更されたため、そのパスは削除しません")
	}

	return parent.Remove(name)
}

// makeExtractionWritableは保持済みの一時領域のサブディレクトリを逐次走査し、0700へ戻して失敗時の削除を可能にする。
// 信頼済み作業領域の後片付け専用で、利用者の任意ディレクトリには使わない。
func makeExtractionWritable(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()

	for {
		entries, readErr := directory.ReadDir(128)

		for _, entry := range entries {
			info, err := root.Lstat(entry.Name())
			if err != nil {
				return err
			}

			if !info.IsDir() {
				continue
			}

			if err := root.Chmod(entry.Name(), 0700); err != nil {
				return err
			}

			child, err := root.OpenRoot(entry.Name())
			if err != nil {
				return err
			}

			err = makeExtractionWritable(child)
			closeErr := child.Close()
			if err := errors.Join(err, closeErr); err != nil {
				return err
			}
		}

		if errors.Is(readErr, io.EOF) {
			return nil
		}

		if readErr != nil {
			return readErr
		}
	}
}
