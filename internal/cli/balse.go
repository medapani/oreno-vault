package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/platformfs"
	"oreno-vault/internal/vault"
)

type resetTargets struct {
	dir string
	key string
}

type resetKey struct {
	root *os.Root
	name string
	info os.FileInfo
}

type resetDirectory struct {
	root *os.Root
	name string
	info os.FileInfo
}

// balseは端末での明示確認とユーザー全体のキャッシュ消去を組み合わせ、Vault・指定鍵の全削除を実行する。
func balse(opts options, out io.Writer) error {
	return resetVault(opts, out, confirmBalse, authcache.ForgetAll)
}

// resetVaultは削除先の正規化・排他・対象検証・鍵の実体保持を済ませてから確認を求める。確認後も鍵の変更を検査し、
// キャッシュ消去とデータ削除の成功後に鍵・ロック・空の保存先を片付ける。途中失敗では部分削除の場合があり、
// 外部バックアップや物理領域は消去しない。
func resetVault(opts options, out io.Writer, confirm func(resetTargets) error, forget func() error) (result error) {
	targets, err := resetPaths(opts)
	if err != nil {
		return err
	}

	s, err := vault.Open(targets.dir, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if s != nil {
		defer func() {
			if s != nil {
				result = errors.Join(result, s.Close())
			}
		}()

		if err := s.ValidateReset(); err != nil {
			return err
		}
	}

	var directories []*resetDirectory
	defer func() {
		for _, directory := range directories {
			result = errors.Join(result, directory.root.Close())
		}
	}()

	for _, path := range []string{targets.dir, filepath.Dir(targets.key)} {
		directory, err := prepareResetDirectory(path)
		if err != nil {
			return err
		}

		if directory != nil {
			directories = append(directories, directory)
		}
	}

	key, err := prepareResetKey(targets.key)
	if err != nil {
		return err
	}

	if key != nil {
		defer func() {
			if key.root != nil {
				result = errors.Join(result, key.root.Close())
			}
		}()

		if s != nil {
			if err := requireOutside(targets.dir, targets.key); err != nil {
				return err
			}
		}
	}

	if err := confirm(targets); err != nil {
		return err
	}

	if key != nil {
		if err := key.validate(); err != nil {
			return err
		}
	}

	// キャッシュの消去に失敗した場合は、データと鍵には手を付けない。
	if err := forget(); err != nil {
		return fmt.Errorf("認証キャッシュを消去できないため、データと鍵の削除を中止しました: %w", err)
	}

	if s != nil {
		if err := s.Reset(); err != nil {
			return err
		}
	}

	// データ削除が成功するまで鍵を残し、データだけ残る失敗を避ける。
	if key != nil {
		if err := key.remove(); err != nil {
			return fmt.Errorf("対象のVaultデータは削除済みですが、鍵の削除・同期に失敗しました: %w", err)
		}

		// Windowsでも親フォルダを除去できるよう、鍵の親ハンドルを先に閉じる。
		root := key.root
		key.root = nil
		if err := root.Close(); err != nil {
			return err
		}
	}

	if s != nil {
		if err := s.RemoveResetLock(); err != nil {
			return fmt.Errorf("データと鍵は削除済みですが、ロックの削除に失敗しました: %w", err)
		}

		err := s.Close()
		s = nil
		if err != nil {
			return err
		}
	}

	for _, directory := range directories {
		if err := directory.removeEmpty(); err != nil {
			return fmt.Errorf("データと鍵は削除済みですが、空フォルダの削除・同期に失敗しました: %w", err)
		}
	}

	_, err = fmt.Fprintln(out, "Vaultデータ・設定・指定した鍵・認証キャッシュを削除しました。initで作り直せます。")
	return err
}

// prepareResetDirectoryは削除予定フォルダの実体と親を保持する。リンク先のフォルダそのものは削除しない。
// 共有され得る祖先はたどらず、保存先と鍵の直近の親だけを後片付けの対象にする。
func prepareResetDirectory(path string) (*resetDirectory, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	info, err := root.Lstat(filepath.Base(path))
	if err != nil || !info.IsDir() {
		root.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}

		return nil, err
	}

	return &resetDirectory{root: root, name: filepath.Base(path), info: info}, nil
}

// removeEmptyは確認前と同じフォルダが空の場合だけ削除し、親を同期する。
// 無関係なファイルや新しく作られたロックがあれば残す。再帰削除はせず、競合で空でなくなった場合も残す。
func (d *resetDirectory) removeEmpty() error {
	current, err := d.root.Lstat(d.name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if !current.IsDir() || !os.SameFile(current, d.info) {
		return errors.New("確認後に削除対象のフォルダが変更されました")
	}

	dir, err := d.root.Open(d.name)
	if err != nil {
		return err
	}

	entries, readErr := dir.ReadDir(1)
	closeErr := dir.Close()
	if len(entries) != 0 {
		return closeErr
	}

	if !errors.Is(readErr, io.EOF) || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}

	if err := d.root.Remove(d.name); err != nil {
		// 空確認後に新規initなどがファイルを作った場合、フォルダを残す。
		dir, openErr := d.root.Open(d.name)
		if openErr == nil {
			entries, _ := dir.ReadDir(1)
			dir.Close()
			if len(entries) != 0 {
				return nil
			}
		}

		return err
	}

	parent, err := d.root.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()

	return platformfs.SyncDirectory(parent)
}

// resetPathsは削除対象の保存先と鍵を絶対パスへそろえ、
// 存在する保存先のリンクを解決して警告表示と操作対象の食い違いを減らす。
func resetPaths(opts options) (resetTargets, error) {
	dir, err := filepath.Abs(opts.dir)
	if err != nil {
		return resetTargets{}, err
	}

	key, err := filepath.Abs(opts.keyFile)
	if err != nil {
		return resetTargets{}, err
	}

	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return resetTargets{}, err
	}

	return resetTargets{dir: dir, key: key}, nil
}

// prepareResetKeyは安全に開ける鍵の実体情報と親ハンドルを保持し、
// 確認後に別のファイルへ差し替わっていないか検証できるようにする。鍵が存在しなければ削除対象なしとして扱う。
func prepareResetKey(path string) (*resetKey, error) {
	f, err := openPrivateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}

	return &resetKey{root: root, name: filepath.Base(path), info: info}, nil
}

// validateは削除予定の鍵が通常ファイルのままで、確認前と同じ実体・サイズ・更新日時か再確認する。
// 確認後の変更を検知して別の鍵の誤削除を避けるが、同一ユーザーの競合変更を原子的に封じるものではない。
func (k *resetKey) validate() error {
	info, err := k.root.Lstat(k.name)
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || !os.SameFile(info, k.info) || info.Size() != k.info.Size() || !info.ModTime().Equal(k.info.ModTime()) {
		return errors.New("確認後にキーファイルが変更されたため、鍵の削除を中止しました")
	}

	return nil
}

// removeは鍵の実体を再検証してから保持した親を基点に削除し、親ディレクトリを同期する。
// 鍵の内容を上書きする物理消去ではない。
func (k *resetKey) remove() error {
	if err := k.validate(); err != nil {
		return err
	}

	if err := k.root.Remove(k.name); err != nil {
		return err
	}

	dir, err := k.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()

	return platformfs.SyncDirectory(dir)
}

// confirmBalseは標準入力と別の端末へ警告を出し、小文字yesの入力による全削除の同意を求める。
// 端末がない場合も確認を迂回せず中止する。
func confirmBalse(targets resetTargets) error {
	tty, err := openTerminal()
	if err != nil {
		return errors.New("削除確認用の端末を開けません。balseには端末からのyes入力が必要です")
	}
	defer tty.Close()

	return readBalseConfirmation(tty, tty, targets)
}

// readBalseConfirmationは削除対象と復号手段喪失・バックアップへの影響を明示し、改行まで完了したyesだけを受理する。
// 最大数バイトの読み取りで長い入力やEOFを拒否し、後続の入力を先読みしない。
func readBalseConfirmation(in io.Reader, out io.Writer, targets resetTargets) error {
	if _, err := fmt.Fprintf(out, "危険: Vaultのデータ・設定・指定した鍵を削除します。取り消せません。\n保存先: %q\nキーファイル: %q\n保存先のovault.enc・.ovault-objects内の暗号化本文・暗号化一時ファイル、および上記の鍵が削除対象です。\n同じ鍵を使う別のVaultやバックアップも、鍵のコピーがなければ復号できなくなります。\nこのOSユーザーの全Vaultの認証キャッシュも消去します。\n最後に.ovault.lockを削除し、空になった保存フォルダと鍵の保存フォルダも削除します。その他のファイルと共有の祖先フォルダは残します。\n削除するには yes と入力してください: ", targets.dir, targets.key); err != nil {
		return err
	}

	var answer []byte
	var next [1]byte

	for len(answer) < 5 {
		if _, err := io.ReadFull(in, next[:]); err != nil {
			return errors.New("yesによる確認がないため、削除を中止しました")
		}

		if next[0] == '\n' {
			if string(answer) == "yes" || string(answer) == "yes\r" {
				return nil
			}

			break
		}

		answer = append(answer, next[0])
	}

	return errors.New("yesによる確認がないため、削除を中止しました")
}
