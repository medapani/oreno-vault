package cli

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// noteClipboardTestBytesはOSクリップボードへ触れず、NUL終端されたUTF-16LEの検証データを作る。
func noteClipboardTestBytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	data := make([]byte, (len(units)+1)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(data[i*2:], unit)
	}

	return data
}

// TestNoteClipboardDecodingは日本語・絵文字・改行・空文字・上限ちょうどのテキストをそのまま変換できることを検証する。
func TestNoteClipboardDecoding(t *testing.T) {
	for _, text := range []string{"", "日本語😀\tvalue\r\nnext\n", "replacement: �", strings.Repeat("x", maxNoteEditBytes), strings.Repeat("\n", maxNoteEditLines-1)} {
		got, err := decodeNoteClipboardText(noteClipboardTestBytes(text))
		if err != nil || got != text {
			t.Fatalf("有効なテキストの変換に失敗しました（%d bytes）: %v", len(text), err)
		}
	}

	// 最初のNULで本文が終わり、アロケータの余白を本文として扱わない。
	data := append(noteClipboardTestBytes("text"), 0xff, 0xff)
	if got, err := decodeNoteClipboardText(data); err != nil || got != "text" {
		t.Fatal("終端後の余白を本文として扱いました", err)
	}
}

// TestNoteClipboardRejectsInvalidDataはUTF-16の不正列・終端欠落・過大入力・制御文字を部分採用せず拒否する。
func TestNoteClipboardRejectsInvalidData(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty_buffer": nil,
		"odd_length":   {0},
		"no_nul":       {'x', 0},
		"high_only":    {0, 0xd8},
		"high_nul":     {0, 0xd8, 0, 0},
		"low_only":     {0, 0xdc, 0, 0},
		"wrong_pair":   {0, 0xd8, 'x', 0, 0, 0},
		"nul_missing":  {0, 0xd8, 0, 0xdc},
		"raw_too_big":  make([]byte, maxNoteClipboardBytes+2),
		"utf8_too_big": noteClipboardTestBytes(strings.Repeat("日", maxNoteEditBytes/3+1)),
		"line_limit":   noteClipboardTestBytes(strings.Repeat("\n", maxNoteEditLines)),
		"escape":       noteClipboardTestBytes("safe\x1b[2J"),
		"save_key":     noteClipboardTestBytes("safe\x13"),
	} {
		t.Run(name, func(t *testing.T) {
			if text, err := decodeNoteClipboardText(data); err == nil || text != "" {
				t.Fatal("不正データの一部または全部を採用しました")
			}
		})
	}
}

// fakeNoteClipboardは実際のクリップボードを変更せず、各APIの呼び出し順と失敗時の解放を記録する。
type fakeNoteClipboard struct {
	data     []byte
	size     uintptr
	fail     string
	calls    []string
	copied   []byte
	closeErr bool
}

// stepは指定された呼び出しを記録し、対象段階だけ失敗させる。
func (f *fakeNoteClipboard) step(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == name || f.closeErr && name == "close" {
		return errors.New("test " + name + " failure")
	}

	return nil
}

// opsはハンドルとアドレスを固定した取得操作を作り、順序とバッファ容量も検証可能にする。
func (f *fakeNoteClipboard) ops() noteClipboardOps {
	return noteClipboardOps{
		open:  func() error { return f.step("open") },
		close: func() error { return f.step("close") },
		data:  func() (uintptr, error) { return 1, f.step("data") },
		size:  func(uintptr) (uintptr, error) { return f.size, f.step("size") },
		lock:  func(uintptr) (uintptr, error) { return 2, f.step("lock") },
		copyMemory: func(address uintptr, target []byte) error {
			if address != 2 || len(target) != int(f.size) {
				return errors.New("unexpected address or buffer size")
			}

			copy(target, f.data)
			f.copied = target
			return f.step("copy")
		},
		unlock: func(uintptr) error { return f.step("unlock") },
	}
}

// TestNoteClipboardResourceCleanupは取得から解除までの順序、すべての失敗段階、コピーの消去を検証する。
func TestNoteClipboardResourceCleanup(t *testing.T) {
	full := []string{"open", "data", "size", "lock", "copy", "unlock", "close"}
	for _, fail := range []string{"", "open", "data", "size", "lock", "copy", "unlock", "close", "decode"} {
		t.Run("fail_"+fail, func(t *testing.T) {
			f := &fakeNoteClipboard{data: noteClipboardTestBytes("日本語\r\n😀"), fail: fail}
			if fail == "decode" {
				f.data = []byte{'x', 0}
			}

			f.size = uintptr(len(f.data))
			text, err := readNoteClipboard(f.ops())
			if fail == "" {
				if err != nil || text != "日本語\r\n😀" {
					t.Fatal("正常取得に失敗しました", err)
				}
			} else if err == nil || text != "" {
				t.Fatal("失敗した取得から本文を返しました", err)
			}

			want := full
			switch fail {
			case "open":
				want = []string{"open"}
			case "data":
				want = []string{"open", "data", "close"}
			case "size":
				want = []string{"open", "data", "size", "close"}
			case "lock":
				want = []string{"open", "data", "size", "lock", "close"}
			}

			if !slices.Equal(f.calls, want) {
				t.Fatalf("解放順序が不正です: %v, want %v", f.calls, want)
			}

			for _, value := range f.copied {
				if value != 0 {
					t.Fatal("一時コピーが消去されていません")
				}
			}
		})
	}

	f := &fakeNoteClipboard{data: noteClipboardTestBytes("ok"), fail: "copy", closeErr: true}
	f.size = uintptr(len(f.data))
	if text, err := readNoteClipboard(f.ops()); text != "" || err == nil || !strings.Contains(err.Error(), "copy") || !strings.Contains(err.Error(), "close") {
		t.Fatal("複数の失敗が正しく報告されません", err)
	}
}

// TestNoteClipboardChecksSizeBeforeReadはサイズ違反時にロック・コピー・巨大なGo領域の確保へ進まないことを検証する。
func TestNoteClipboardChecksSizeBeforeRead(t *testing.T) {
	for _, size := range []uintptr{0, 1, 3, uintptr(maxNoteClipboardBytes + 2), ^uintptr(0)} {
		f := &fakeNoteClipboard{size: size}
		if text, err := readNoteClipboard(f.ops()); err == nil || text != "" {
			t.Fatal("サイズ違反を受け付けました", size)
		}

		if !slices.Equal(f.calls, []string{"open", "data", "size", "close"}) {
			t.Fatal("サイズ検証より先に読み取りました", f.calls)
		}
	}
}

// TestNoteEditorF2PastesOnceは明示キーでだけ読み取り、複数行を一括挿入し、保存や既存貼り付けを妨げないことを検証する。
func TestNoteEditorF2PastesOnce(t *testing.T) {
	saves, reads, changes := 0, 0, 0
	editor := newNoteEditorUI("memo", "before", func(string) error { saves++; return nil })
	text := strings.Repeat("日本語😀\tvalue\r\n", 1000)
	editor.readClipboard = func() (string, error) { reads++; return text, nil }
	editor.showStatus("")
	if reads != 0 || !strings.Contains(editor.status.GetText(false), "F2") {
		t.Fatal("明示操作前に読み取ったか、F2案内がありません")
	}

	editor.area.SetChangedFunc(func() { changes++; editor.lines = strings.Count(editor.area.GetText(), "\n") + 1 })
	if event := editor.handleKey(tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModAlt)); event == nil || reads != 0 {
		t.Fatal("修飾されたF2でクリップボードを読み取りました")
	}

	editor.area.Select(0, len("before"))
	if event := editor.handleKey(tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone)); event != nil || reads != 1 || changes != 1 || saves != 0 || editor.area.GetText() != text {
		t.Fatal("F2が1回の貼り付けになっていません")
	}

	// 端末から届く従来の貼り付けは、OSクリップボードを読み取らず同じ経路で処理する。
	editor.area.PasteHandler()("terminal", func(tview.Primitive) {})
	if reads != 1 || changes != 2 || editor.area.GetText() != text+"terminal" {
		t.Fatal("従来の貼り付けに干渉しました")
	}
}

// TestNoteEditorF2RejectsWithoutChangesはエラー・空・過大・不正文字を拒否し、選択範囲と本文を維持することを検証する。
func TestNoteEditorF2RejectsWithoutChanges(t *testing.T) {
	for name, text := range map[string]string{
		"empty": "", "bytes": strings.Repeat("x", maxNoteEditBytes+1),
		"lines": strings.Repeat("\n", maxNoteEditLines), "control": "x\x13", "invalid_utf8": string([]byte{0xff}), "error": "",
	} {
		t.Run(name, func(t *testing.T) {
			editor := newNoteEditorUI("memo", "original", func(string) error { t.Fatal("貼り付けで保存しました"); return nil })
			editor.readClipboard = func() (string, error) {
				if name == "error" {
					return "", errors.New("test unavailable")
				}

				return text, nil
			}
			editor.area.Select(1, 4)
			before, start, end := editor.area.GetSelection()
			editor.handleKey(tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone))
			after, afterStart, afterEnd := editor.area.GetSelection()
			if editor.area.GetText() != "original" || before != after || start != afterStart || end != afterEnd {
				t.Fatal("失敗した貼り付けで本文または選択範囲が変わりました")
			}
		})
	}

	editor := newNoteEditorUI("memo", strings.Repeat("x", maxNoteEditBytes-1), func(string) error { return nil })
	editor.readClipboard = func() (string, error) { return "AB", nil }
	editor.handleKey(tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone))
	if editor.area.GetTextLength() != maxNoteEditBytes-1 {
		t.Fatal("挿入後の容量超過を許可しました")
	}

	// 選択範囲の置換なら上限ちょうどの全文を1回で採用できる。
	editor.area.Select(0, editor.area.GetTextLength())
	editor.readClipboard = func() (string, error) { return strings.Repeat("y", maxNoteEditBytes), nil }
	editor.handleKey(tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone))
	if editor.area.GetTextLength() != maxNoteEditBytes || !strings.HasPrefix(editor.area.GetText(), "yyy") {
		t.Fatal("選択を差し引いた容量判定が不正です")
	}
}

// TestNoteEditorF2Unavailableは対応機能がない場合にF2を消費せず、取得も本文変更もしないことを検証する。
func TestNoteEditorF2Unavailable(t *testing.T) {
	editor := newNoteEditorUI("memo", "original", func(string) error { return nil })
	editor.readClipboard = nil
	editor.showStatus("")
	key := tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone)
	if editor.handleKey(key) != key || editor.area.GetText() != "original" || strings.Contains(editor.status.GetText(false), "F2") {
		t.Fatal("対応していないF2操作を登録しました")
	}
}
