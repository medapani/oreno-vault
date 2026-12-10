package authcache

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// RunHelperは継承パイプから記憶時間とパスワードを上限付きで読み、クラッシュ報告の抑制と接続先名の検証後に待受を始める。
// パスワードは有効期間中、平文のバイト列として保持し、復帰時に入力バッファを消去する。
// 引数による秘密の受け渡しは行わない。
func RunHelper(path string) error {
	if err := restrictCrashReporting(); err != nil {
		return err
	}

	secret, ready := os.Stdin, os.Stdout
	if secret == nil || ready == nil {
		return errors.New("認証キャッシュの起動用パイプがありません")
	}
	defer secret.Close()
	defer ready.Close()

	packet, err := io.ReadAll(io.LimitReader(secret, 8+maxPasswordSize+1))
	defer clear(packet)

	if err != nil {
		return err
	}

	secret.Close()
	if len(packet) <= 8 || len(packet) > 8+maxPasswordSize {
		return errors.New("認証キャッシュの起動データが不正です")
	}

	encodedLifetime := binary.BigEndian.Uint64(packet[:8])
	if encodedLifetime == 0 || encodedLifetime > uint64(MaxLifetime) {
		return errors.New("認証キャッシュの記憶時間が不正です")
	}

	lifetime := time.Duration(encodedLifetime)
	password := packet[8:]
	if err := validHelperEndpoint(path); err != nil {
		return err
	}

	return serve(path, password, lifetime, func() error {
		_, err := ready.Write([]byte{1})
		ready.Close()
		return err
	})
}

// serveはパスワードをメモリに保持して取得・消去要求を順次処理し、起動時からの固定期限で終了する。
// 期限監視で待受や応答待ちを解除し、終了時に保持領域を消去する。
// 同じOSユーザーや管理者によるメモリ読み取りを防ぐ実装ではない。
func serve(path string, password []byte, lifetime time.Duration, notify func() error) error {
	defer clear(password)

	listener, err := listenEndpoint(path)
	if err != nil {
		return err
	}
	defer listener.Close()

	expires := time.Now().Add(lifetime)
	state := &serverConnections{}
	stop := make(chan struct{})
	defer close(stop)

	go expireServer(listener, state, expires, stop)
	if err := notify(); err != nil {
		return err
	}

	for {
		if !beforeExpiry(time.Now(), expires) {
			return nil
		}

		conn, err := listener.Accept()
		if err != nil {
			if !beforeExpiry(time.Now(), expires) {
				return nil
			}

			return err
		}

		state.set(conn)
		if !beforeExpiry(time.Now(), expires) {
			conn.Close()
			return nil
		}

		stop := handleConnection(conn, listener, password, expires)
		conn.Close()
		state.set(nil)
		if stop {
			return nil
		}
	}
}

// handleConnectionは接続期限をキャッシュ期限以下に制限し、期限を再確認してから1バイトの要求を処理する。
// 消去時は待受を閉じて保持領域を消去してから応答し、取得時は期限を延長せず平文を返す。
func handleConnection(conn net.Conn, listener net.Listener, password []byte, expires time.Time) bool {
	deadline := time.Now().Add(ioTimeout)
	if expires.Before(deadline) {
		deadline = expires
	}

	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}

	var operation [1]byte
	if _, err := io.ReadFull(conn, operation[:]); err != nil {
		return false
	}

	if !beforeExpiry(time.Now(), expires) || operation[0] == 'f' {
		// 消去完了を返す前にソケットも閉じ、次の補助プロセスと競合させない。
		listener.Close()
		clear(password)
		replyPassword(conn, nil)
		return true
	}

	if operation[0] == 'g' {
		replyPassword(conn, password)
	}

	return false
}

// beforeExpiryは単調時計と壁時計の両方が期限前か確認する。時計の進みやスリープからの復帰後にも、
// 期限を過ぎたパスワードを返さないための判定に使う。
func beforeExpiry(now, expires time.Time) bool {
	// 単調時計と壁時計のどちらかで期限を過ぎたら無効にする。
	return now.Before(expires) && now.Round(0).Before(expires.Round(0))
}

// serverConnectionsは、期限切れ時に処理途中の接続も解除するための状態だけを共有する。
type serverConnections struct {
	mutex  sync.Mutex
	active net.Conn
}

// setは現在処理中の接続をミューテックスで保護して登録・解除し、期限監視とのデータ競合を避ける。
func (s *serverConnections) set(conn net.Conn) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.active = conn
}

// interruptはミューテックスで保護した処理中接続を閉じ、
// 期限を過ぎても無応答の相手がパスワードの消去を遅らせないようにする。
func (s *serverConnections) interrupt() {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.active != nil {
		s.active.Close()
	}
}

// expireServerは最大1秒間隔で固定期限を再確認し、期限切れ時は待受と処理中接続を閉じる。
// 相手が要求や受信通知を送らなくてもサーバー処理を終了へ進め、保持領域の消去につなげる。
func expireServer(listener net.Listener, state *serverConnections, expires time.Time, stop <-chan struct{}) {
	for {
		if !beforeExpiry(time.Now(), expires) {
			listener.Close()
			state.interrupt()
			return
		}

		delay := min(time.Second, time.Until(expires))
		timer := time.NewTimer(delay)

		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// replyPasswordは長さ付きのパスワード応答を送り、接続期限内で受信完了通知を待つ。
// Windowsで未読の名前付きパイプ応答が接続終了時に失われるのを避け、
// 無応答相手との無期限待機は呼び出し側の期限設定で防ぐ。
func replyPassword(conn net.Conn, password []byte) {
	if err := writePassword(conn, password); err != nil {
		return
	}

	var acknowledged [1]byte
	// 期限切れや切断では応答を完了できないため、通知待ちを打ち切る。
	if _, err := io.ReadFull(conn, acknowledged[:]); err != nil {
		return
	}
}
