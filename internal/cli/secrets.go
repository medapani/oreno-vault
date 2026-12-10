package cli

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"oreno-vault/internal/platformfs"
	"oreno-vault/internal/vault"
)

// readPrivateFileは秘密ファイルの所有者・権限・種類・リンクをOS別に検証して開き、上限付きで読み取る。
// 成功した平文の消去は呼び出し側が行う。
func readPrivateFile(path string, limit int64) ([]byte, error) {
	f, err := openPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return vault.ReadLimited(f, limit)
}

// readPasswordは既定のパスワード要件で入力を読み取る。
// 初期化や設定変更で固有の要件を使う場合はreadPasswordWithSettingsを呼ぶ。
func readPassword(path, prompt string, confirm bool) ([]byte, error) {
	return readPasswordWithSettings(path, prompt, confirm, vault.DefaultSettings())
}

// readPasswordWithSettingsは非公開ファイルまたは標準入力と別の端末からパスワードを読み、
// 文字数・UTF-8・バイト数を検証する。端末では表示を抑制し、確認用の再入力は照合後に消去する。
// ファイル末尾の改行は1つだけ除き、空白は保持する。
func readPasswordWithSettings(path, prompt string, confirm bool, settings vault.Settings) ([]byte, error) {
	if path != "" {
		data, err := readPrivateFile(path, 1026)
		if err != nil {
			return nil, err
		}

		// テキストファイルの末尾改行を1つだけ取り除き、空白は保持する。
		password := bytes.TrimSuffix(data, []byte("\n"))
		if len(password) != len(data) {
			password = bytes.TrimSuffix(password, []byte("\r"))
		}

		if err := settings.ValidatePassword(password); err != nil {
			clear(data)
			return nil, err
		}

		return password, nil
	}

	// メモの標準入力と競合させず、端末に直接パスワードを問い合わせる。
	tty, err := openTerminal()
	if err != nil {
		return nil, errors.New("端末を開けません。自動実行では--password-fileを指定してください")
	}
	defer tty.Close()

	read := func(label string) ([]byte, error) {
		value, readErr := readTerminalPassword(tty.Fd(), func() error {
			_, err := fmt.Fprint(tty, label)
			return err
		})
		_, writeErr := fmt.Fprintln(tty)
		err := errors.Join(readErr, writeErr)
		if err != nil {
			clear(value)
			return nil, err
		}

		return value, nil
	}
	password, err := read(prompt)
	if err != nil {
		clear(password)
		return nil, err
	}

	if err := settings.ValidatePassword(password); err != nil {
		clear(password)
		return nil, err
	}

	if confirm {
		again, err := read("再入力: ")
		matches := bytes.Equal(password, again)
		clear(again)
		if err != nil {
			clear(password)
			return nil, err
		}
		if !matches {
			clear(password)
			return nil, errors.New("パスワードの確認に失敗しました")
		}
	}

	return password, nil
}

// loadKeyは検証済み秘密ファイルから最大33バイトを読み、32バイトちょうどの乱数鍵だけを受理する。
// テキストの改行除去や整形は行わず、失敗した読込領域を消去する。
func loadKey(path string) ([]byte, error) {
	f, err := openPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// 1バイト余分に読み、容量超過も鍵長のエラーとして伝える。
	key, err := io.ReadAll(io.LimitReader(f, vault.KeySize+1))
	if err != nil {
		clear(key)
		return nil, err
	}

	if len(key) != vault.KeySize {
		clear(key)
		return nil, errors.New("キーファイルは32バイトである必要があります")
	}

	return key, nil
}

// requireSeparateSecretsは指定されたキーファイルと各パスワードファイルが同じ実体ではないか検証する。
// パス表記が違っても同じ実体なら拒否し、独立した秘密を同じファイルで代用させない。
func requireSeparateSecrets(opts options) error {
	keyInfo, err := os.Stat(opts.keyFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	for _, path := range []string{opts.passwordFile, opts.newPasswordFile} {
		if path == "" {
			continue
		}

		info, err := os.Stat(path)
		if err != nil {
			return err
		}

		if os.SameFile(keyInfo, info) {
			return errors.New("キーファイルとパスワードファイルには別々のファイルを指定してください")
		}
	}

	return nil
}

// createKeyは暗号学的乱数で32バイト鍵を作り、既存ファイルを上書きせず非公開ファイルへ保存する。失敗時の鍵領域を消去し、
// 成功時のコピー管理は呼び出し側に委ねる。
func createKey(path string) ([]byte, error) {
	key := make([]byte, vault.KeySize)
	rand.Read(key)
	if err := writeExclusive(path, key); err != nil {
		clear(key)
		return nil, err
	}

	return key, nil
}

// requireOutsideは保存先と秘密ファイルの親のリンクを解決して相対関係を調べ、
// 秘密をVaultフォルダ内へ配置する誤設定を拒否する。未作成の親も既存祖先から解決し、
// Vaultのコピーに復号鍵が同梱される運用を避ける。
func requireOutside(dir, path string) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}

	parent, err := resolveParentWithMissing(filepath.Dir(path))
	if err != nil {
		return err
	}

	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}

	candidate, err := filepath.Abs(filepath.Join(parent, filepath.Base(path)))
	if err != nil {
		return err
	}

	if !strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(candidate)) {
		return nil
	}

	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return err
	}

	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return errors.New("キーファイル・パスワードファイルはVaultフォルダの外に保管してください")
	}

	return nil
}

// writeExclusiveは既存出力を上書きせずバイト列を保存し、短い書き込みも失敗として後片付けへ伝える。
// 非公開作成・同期・失敗時削除はwriteExclusiveFromへ委ねる。
func writeExclusive(path string, data []byte) (result error) {
	return writeExclusiveFrom(path, func(out io.Writer) error {
		n, err := out.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}

		return err
	})
}

// writeExclusiveFromは非公開ファイルを排他的に作成し、コールバックの書き込み・ファイル同期・クローズ・親同期を行う。
// 途中失敗では部分出力を削除し、削除失敗も返す。すでに公開された出力の同期失敗でも後片付け対象になる。
func writeExclusiveFrom(path string, write func(io.Writer) error) (result error) {
	f, err := platformfs.CreatePrivate(path)
	if err != nil {
		return err
	}
	// 書き込み途中で失敗した場合、部分的な出力を完成品として残さない。
	defer func() {
		if result != nil {
			result = errors.Join(result, os.Remove(path))
		}
	}()

	writeErr := write(f)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}

	// キーファイルの作成自体も永続化してからVaultの初期化を行う。
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()

	return platformfs.SyncDirectory(dir)
}
