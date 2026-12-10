package cli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rivo/tview"
)

// OS側の割り当てにはUTF-16本文と余白があるため、取得前は4MiBまでに制限する。
// UTF-8への変換中と挿入前には、別途本文1MiB・10000行の上限を適用する。
const maxNoteClipboardBytes = 4 * maxNoteEditBytes

// noteClipboardOpsはクリップボードの取得と解放を分離し、失敗経路でも解放することを実データなしで検証可能にする。
// copyMemoryは現在プロセス内の、lockで取得した領域だけをコピーする。
type noteClipboardOps struct {
	open       func() error
	close      func() error
	data       func() (uintptr, error)
	size       func(uintptr) (uintptr, error)
	lock       func(uintptr) (uintptr, error)
	copyMemory func(uintptr, []byte) error
	unlock     func(uintptr) error
}

// readNoteClipboardは同じOSスレッドでクリップボードを開き、検証済みサイズのコピーだけを変換して返す。
// OS所有のハンドルを解放・変更せず、成功したopen/lockには必ずclose/unlockを対応させる。
// 後片付けも含めて成功した場合だけ本文を返し、失敗時に途中のテキストを挿入させない。
func readNoteClipboard(ops noteClipboardOps) (text string, result error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := ops.open(); err != nil {
		return "", fmt.Errorf("クリップボードを開けません。ほかのアプリの操作後に再試行してください: %w", err)
	}
	defer func() {
		if err := ops.close(); err != nil {
			text = ""
			result = errors.Join(result, fmt.Errorf("クリップボードを閉じられません: %w", err))
		}
	}()

	handle, err := ops.data()
	if err != nil {
		return "", fmt.Errorf("クリップボードのテキストを取得できません: %w", err)
	}

	size, err := ops.size(handle)
	if err != nil {
		return "", fmt.Errorf("クリップボードのサイズを取得できません: %w", err)
	}

	if size > uintptr(maxNoteClipboardBytes) {
		return "", noteEditLimitError()
	}

	if size < 2 || size%2 != 0 {
		return "", errors.New("クリップボードのUTF-16データのサイズが不正です")
	}

	address, err := ops.lock(handle)
	if err != nil {
		return "", fmt.Errorf("クリップボードのメモリを読み取れません: %w", err)
	}
	defer func() {
		if err := ops.unlock(handle); err != nil {
			text = ""
			result = errors.Join(result, fmt.Errorf("クリップボードのメモリロックを解除できません: %w", err))
		}
	}()

	// OSの領域を直接文字列として保持せず、上限付きコピーだけを扱う。コピーは処理後に消去する。
	data := make([]byte, int(size))
	defer clear(data)
	if err := ops.copyMemory(address, data); err != nil {
		return "", fmt.Errorf("クリップボードの内容を読み取れません: %w", err)
	}

	return decodeNoteClipboardText(data)
}

// decodeNoteClipboardTextはNUL終端されたUTF-16LEを厳密に検証し、UTF-8へ変換する。
// 不正なサロゲートを置換文字でごまかさず、終端欠落・出力容量・行数・制御文字の違反は全体を拒否する。
// 最初のNULより後ろの割り当て余白は本文として扱わず、変換中も1MiBを超える文字列を作らない。
func decodeNoteClipboardText(data []byte) (string, error) {
	if len(data) > maxNoteClipboardBytes {
		return "", noteEditLimitError()
	}

	if len(data) < 2 || len(data)%2 != 0 {
		return "", errors.New("クリップボードのUTF-16データのサイズが不正です")
	}

	var text strings.Builder
	for offset := 0; offset < len(data); offset += 2 {
		character := rune(binary.LittleEndian.Uint16(data[offset:]))
		if character == 0 {
			value := text.String()
			if err := validateNoteEditText(value); err != nil {
				return "", err
			}

			return value, nil
		}

		if utf16.IsSurrogate(character) {
			if offset+4 > len(data) {
				return "", errors.New("クリップボードに不正なUTF-16文字が含まれています")
			}

			next := rune(binary.LittleEndian.Uint16(data[offset+2:]))
			character = utf16.DecodeRune(character, next)
			if character == utf8.RuneError {
				return "", errors.New("クリップボードに不正なUTF-16文字が含まれています")
			}

			offset += 2
		}

		if text.Len()+utf8.RuneLen(character) > maxNoteEditBytes {
			return "", noteEditLimitError()
		}

		text.WriteRune(character)
	}

	return "", errors.New("クリップボードのテキストに終端がありません")
}

// pasteSystemClipboardは明示的なF2操作でだけOSのテキストを読み、検証成功後に1回で貼り付ける。
// 取得失敗・上限超過・不適合文字では本文と選択範囲を維持し、保存処理は呼び出さない。
func (e *noteEditorUI) pasteSystemClipboard() {
	text, err := e.readClipboard()
	if err != nil {
		e.showStatus("貼り付けできません: " + err.Error())
		return
	}

	if text == "" {
		e.showStatus("クリップボードのテキストが空です。")
		return
	}

	e.area.PasteHandler()(text, func(tview.Primitive) {})
}
