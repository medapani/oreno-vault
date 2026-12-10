//go:build darwin || linux || windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"unicode/utf8"

	"oreno-vault/internal/vault"
)

// passwordInputは待機時間を制限した同期入力と、未処理文字の破棄・元の端末設定の復元を提供する。
// nextは入力待ちでも定期的に戻り、シグナル確認を妨げない。同じ端末を並行して読み取らない。
type passwordInput interface {
	next() ([]byte, error)
	discard() error
	restore() error
}

// readTerminalPasswordはOS別の非表示入力を、共通の中断・上限・後片付け処理で包む。
// プロンプトは非表示設定が成功してから出し、表示直後に入力された秘密のエコーを避ける。
func readTerminalPassword(fd uintptr, prompt func() error) ([]byte, error) {
	return readHiddenPassword(func() (passwordInput, error) { return newPasswordInput(fd) }, prompt)
}

// readHiddenPasswordは端末変更より前にシグナル受付を開始し、復元が終わるまで受付を維持する。
// シグナル処理用の読取goroutineは作らず、閉じたFDへの遅延読取や設定復元の競合を避ける。
func readHiddenPassword(open func() (passwordInput, error), prompt func() error) (value []byte, result error) {
	signals := make(chan os.Signal, 3)
	signal.Notify(signals, passwordSignals()...)
	var input passwordInput
	defer func() { finishPasswordInput(input, signals, &value, &result) }()

	var err error
	input, err = open()
	if err != nil {
		return nil, err
	}

	if err := prompt(); err != nil {
		return nil, err
	}

	return collectPasswordInput(input, signals)
}

// collectPasswordInputは秘密を最大1024バイトの領域へ蓄え、改行・EOF・中断・入力失敗を処理する。
// 中断や容量超過は途中の秘密を成功結果にせず消去する。Windowsの削除キーもUTF-8の文字境界で扱う。
func collectPasswordInput(input passwordInput, signals <-chan os.Signal) (value []byte, result error) {
	value = make([]byte, 0, vault.MaxPasswordBytes)
	defer func() {
		if result != nil {
			clear(value[:cap(value)])
			value = nil
		}
	}()

	for {
		select {
		case received := <-signals:
			return value, &passwordInterrupted{signal: received}
		default:
		}

		data, err := input.next()
		if err != nil {
			if errors.Is(err, io.EOF) && len(value) > 0 {
				return value, nil
			}

			return value, err
		}

		for _, character := range data {
			switch character {
			case 3:
				return value, &passwordInterrupted{signal: os.Interrupt}
			case '\n':
				return value, nil
			case '\r':
				continue
			case '\b':
				if len(value) > 0 {
					_, size := utf8.DecodeLastRune(value)
					clear(value[len(value)-size:])
					value = value[:len(value)-size]
				}
			default:
				if len(value) == vault.MaxPasswordBytes {
					return value, errors.New("パスワードは1024バイト以内で入力してください")
				}

				value = append(value, character)
			}
		}
	}
}

// finishPasswordInputは失敗時の未処理入力を捨て、元の設定へ戻してからシグナル受付を解除する。
// Stop後も保留中の通知を確認し、終了直前の中断を成功扱いしない。復元失敗も返し、秘密は返さない。
func finishPasswordInput(input passwordInput, signals chan os.Signal, value *[]byte, result *error) {
	discarded := false
	if input != nil {
		if *result != nil {
			*result = errors.Join(*result, input.discard())
			discarded = true
		}

		if err := input.restore(); err != nil {
			*result = errors.Join(*result, fmt.Errorf("端末設定を復元できません。端末の復旧が必要です: %w", err))
		}
	}

	signal.Stop(signals)
	select {
	case received := <-signals:
		*result = errors.Join(*result, &passwordInterrupted{signal: received})
	default:
	}

	if *result != nil {
		if input != nil && !discarded {
			*result = errors.Join(*result, input.discard())
		}

		clear(*value)
		*value = nil
	}
}
