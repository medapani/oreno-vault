// Package authcacheは、認証済みパスワードを期限付きで補助プロセスのメモリに保持する。
package authcache

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const (
	MaxLifetime     = 24 * time.Hour
	HelperCommand   = "__vault-auth-cache"
	maxPasswordSize = 1024
	ioTimeout       = 2 * time.Second
)

type Client struct {
	path string
}

// Supportedは安全な認証キャッシュを提供するOSかを返す。
func Supported() bool {
	return runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"
}

// Newは保存先の実体パスとキーファイルの内容からキャッシュ識別子を作り、別Vaultや別鍵への認証情報の流用を防ぐ。
// 識別子は秘密の代わりには使わず、接続先の保護はOS別の権限検証で行う。未対応OSでは無効なクライアントを返す。
func New(dir string, key []byte) (*Client, error) {
	if !Supported() {
		return &Client{}, nil
	}

	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}

	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return nil, err
	}

	// 保存先と鍵の内容を組み合わせ、別のVaultや別の鍵の認証を流用しない。
	hash := sha256.New()
	hash.Write([]byte("vault-auth/v1\x00" + canonical + "\x00"))
	hash.Write(key)
	id := hex.EncodeToString(hash.Sum(nil))[:32]
	endpoint, err := newEndpoint(id)
	if err != nil {
		return nil, err
	}

	return &Client{path: endpoint}, nil
}

// ForgetAllは、鍵やVaultファイルを失った場合も利用者の全キャッシュを消去する。
func ForgetAll() error { return forgetAllCaches() }

// Getは検証済みのローカル接続先から記憶中のパスワードを取得する。返された平文の消去は呼び出し側が行い、
// 読み出しによって有効期限は延長しない。
func (c *Client) Get() ([]byte, error) {
	return c.exchange('g')
}

// Forgetは対象キャッシュへ消去要求を送り、受信した応答バッファを消去する。Windowsでは接続のEOFも確認し、
// 同じ名前で次の補助プロセスを起動できる状態まで待つ。
func (c *Client) Forget() error {
	password, err := c.exchange('f')
	clear(password)
	return err
}

// exchangeはOS別の接続先検証後、短いI/O期限付きで取得・消去要求を送り、応答サイズを制限して受信完了を通知する。
// 接続先が存在しない場合は空の結果とし、その他の検証失敗をキャッシュなしと混同しない。
func (c *Client) exchange(operation byte) ([]byte, error) {
	if !Supported() {
		return nil, nil
	}

	conn, err := dialEndpoint(c.path)
	if err != nil {
		if endpointUnavailable(err) {
			return nil, nil
		}

		return nil, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		return nil, err
	}

	if _, err := conn.Write([]byte{operation}); err != nil {
		return nil, err
	}

	password, err := readPassword(conn)
	if err != nil {
		return nil, err
	}

	// サーバーが読み取り済みの応答を破棄せずに接続を閉じられるよう通知する。
	if _, err := conn.Write([]byte{1}); err != nil {
		clear(password)
		return nil, err
	}

	if operation == 'f' {
		// Windowsは最後の接続ハンドルを閉じるまで同名パイプを作り直せない。
		var tail [1]byte
		n, err := conn.Read(tail[:])
		if n != 0 || err != io.EOF {
			clear(password)
			if err == nil {
				err = errors.New("認証キャッシュの終了応答が不正です")
			}

			return nil, err
		}
	}

	return password, nil
}

// Rememberはパスワード長と記憶時間を検証し、既存キャッシュを終了させてから新しい補助プロセスを起動する。
// 保持する内容はパスワードの平文であり、期限付きのプロセスメモリに置く。
func (c *Client) Remember(password []byte, lifetime time.Duration) error {
	if !Supported() {
		return errors.New("このOSでは認証キャッシュは未対応です")
	}

	if lifetime <= 0 || lifetime > MaxLifetime {
		return errors.New("認証キャッシュの記憶時間が不正です")
	}

	if len(password) == 0 || len(password) > maxPasswordSize {
		return errors.New("認証キャッシュに保持するパスワードの長さが不正です")
	}

	if err := prepareEndpoint(c); err != nil {
		return err
	}

	return c.start(password, lifetime)
}

// startは同じ実行ファイルを端末から切り離して起動し、パスワードと期限を匿名パイプで渡す。
// 秘密を引数・環境変数・保存ファイルに載せず、待受完了通知を受けるまで戻らない。
// 起動失敗やタイムアウトでは子を終了させ、送信用バッファを消去する。
func (c *Client) start(password []byte, lifetime time.Duration) error {
	if lifetime <= 0 || lifetime > MaxLifetime {
		return errors.New("認証キャッシュの記憶時間が不正です")
	}

	executable, err := os.Executable()
	if err != nil {
		return err
	}

	secretRead, secretWrite, err := os.Pipe()
	if err != nil {
		return err
	}
	defer secretRead.Close()
	defer secretWrite.Close()

	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		return err
	}
	defer readyRead.Close()
	defer readyWrite.Close()

	// 秘密は引数・環境変数・ファイルへ出さず、継承した匿名パイプで渡す。
	// 親コマンド終了後も記憶を保持するため、親の終了でキャンセルされないcontextを使う。
	// 起動待ちはwaitForReady、保持期限は補助プロセス自身が制限する。
	cmd := exec.CommandContext(context.Background(), executable, HelperCommand, c.path)
	cmd.Stdin = secretRead
	cmd.Stdout = readyWrite
	configureChild(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}

	secretRead.Close()
	readyWrite.Close()
	packet := binary.BigEndian.AppendUint64(nil, uint64(lifetime))
	packet = append(packet, password...)
	defer clear(packet)

	if _, err := secretWrite.Write(packet); err != nil {
		return errors.Join(err, stopHelper(cmd))
	}

	secretWrite.Close()
	if err := waitForReady(readyRead); err != nil {
		return errors.Join(err, stopHelper(cmd))
	}

	// 起動後の終了結果は呼び出し元へ返せないが、WaitしてOSのプロセス資源を回収する。
	go func() { _ = cmd.Wait() }()
	return nil
}

// waitForReadyは補助プロセスの待受完了通知をI/O期限内に待ち、不正な通知と起動失敗を報告する。
// OSごとの匿名パイプの期限対応には依存せず、失敗後の子プロセス終了は呼び出し側へ委ねる。
func waitForReady(reader io.Reader) error {
	done := make(chan error, 1)
	go func() {
		var ready [1]byte
		_, err := io.ReadFull(reader, ready[:])
		if err == nil && ready[0] != 1 {
			err = errors.New("起動通知が不正です")
		}

		done <- err
	}()
	timer := time.NewTimer(ioTimeout)
	defer timer.Stop()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("認証キャッシュの補助プロセスを起動できませんでした: %w", err)
		}

		return nil
	case <-timer.C:
		return errors.New("認証キャッシュの補助プロセスの起動がタイムアウトしました")
	}
}

// readPasswordは2バイトの長さヘッダーを検証し、最大1024バイトの平文だけを確保して読む。途中失敗時の領域は消去し、
// 成功時の消去は利用側へ委ねる。
func readPassword(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	size := int(binary.BigEndian.Uint16(header[:]))
	if size > maxPasswordSize {
		return nil, errors.New("認証キャッシュの応答サイズが不正です")
	}

	password := make([]byte, size)
	if _, err := io.ReadFull(r, password); err != nil {
		clear(password)
		return nil, err
	}

	return password, nil
}

// writePasswordは平文パスワードを長さ付き応答として書き、短い書き込みも失敗扱いにする。送信に使ったコピーは消去するが、
// OSの通信バッファまでの消去は保証しない。
func writePassword(w io.Writer, password []byte) error {
	size := len(password)
	if size > maxPasswordSize {
		return errors.New("認証キャッシュの応答サイズが不正です")
	}

	packet := make([]byte, 2+size)
	defer clear(packet)

	binary.BigEndian.PutUint16(packet[:2], uint16(size))
	copy(packet[2:], password)
	n, err := w.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}

	return err
}

// stopHelperは起動に失敗した補助プロセスを終了して回収し、後片付け自体の失敗も返す。
// 既に終了済みの場合と強制終了による非ゼロ終了コードは、想定した後片付け結果として扱う。
func stopHelper(cmd *exec.Cmd) error {
	killErr := cmd.Process.Kill()
	if errors.Is(killErr, os.ErrProcessDone) {
		killErr = nil
	}

	waitErr := cmd.Wait()
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		waitErr = nil
	}

	return errors.Join(killErr, waitErr)
}
