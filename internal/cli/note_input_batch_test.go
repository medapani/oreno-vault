package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

// noteInputTestScreenは読み取り済みイベントだけを除去し、ネイティブのキー列を端末実機なしで再現する。
type noteInputTestScreen struct {
	tcell.Screen
	events []tcell.Event
}

// PollEventは投入したイベントを順に返し、尽きた場合は画面終了を表すnilを返す。
func (s *noteInputTestScreen) PollEvent() tcell.Event {
	if len(s.events) == 0 {
		return nil
	}

	event := s.events[0]
	s.events[0] = nil
	s.events = s.events[1:]
	return event
}

// HasPendingEventはキー列に未処理のイベントがあるか返す。
func (s *noteInputTestScreen) HasPendingEvent() bool { return len(s.events) != 0 }

// noteTextKeysはWindowsの通常キーイベントと同じ形で、文字・タブ・Enterの入力列を作る。
func noteTextKeys(text string) []tcell.Event {
	events := make([]tcell.Event, 0, len(text))
	for _, character := range text {
		key := tcell.KeyRune
		switch character {
		case '\n':
			key = tcell.KeyEnter
		case '\t':
			key = tcell.KeyTab
		}

		events = append(events, tcell.NewEventKey(key, character, tcell.ModNone))
	}

	return events
}

// TestNoteInputBatchBoundariesは文字列の分割上限、操作キーの順序、単独文字と修飾キーの維持を検証する。
func TestNoteInputBatchBoundaries(t *testing.T) {
	text := strings.Repeat("日本語x\t", noteInputBatchKeys)
	source := noteTextKeys(text)
	barriers := []tcell.Event{
		tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone),
		tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone),
		tcell.NewEventKey(tcell.KeyLeft, 0, tcell.ModNone),
		tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone),
		tcell.NewEventKey(tcell.KeyRune, 'b', tcell.ModAlt),
	}
	for _, barrier := range barriers {
		source = append(source, barrier)
		source = append(source, noteTextKeys("ab")...)
	}

	screen := &noteInputBatchScreen{Screen: &noteInputTestScreen{events: source}}
	var got strings.Builder
	var batchSize, batches, barrierIndex int
	pasting := false
	for event := screen.PollEvent(); event != nil; event = screen.PollEvent() {
		if paste, ok := event.(*tcell.EventPaste); ok {
			if paste.Start() {
				if pasting {
					t.Fatal("貼り付けの開始を二重に挿入しました")
				}

				pasting, batchSize = true, 0
			} else {
				if !pasting || batchSize < 2 || batchSize > noteInputBatchKeys {
					t.Fatalf("一括入力の区間が不正です: %d", batchSize)
				}

				pasting = false
				batches++
			}

			continue
		}

		if noteBatchKey(event) {
			key := event.(*tcell.EventKey)
			if key.Key() == tcell.KeyTab {
				got.WriteByte('\t')
			} else {
				got.WriteRune(key.Rune())
			}

			if pasting {
				batchSize++
			}
			continue
		}

		if pasting || barrierIndex >= len(barriers) || event != barriers[barrierIndex] {
			t.Fatal("操作キーの順序が変わりました")
		}

		barrierIndex++
	}

	if got.String() != text+strings.Repeat("ab", len(barriers)) || barrierIndex != len(barriers) || batches < 2 || screen.pending != nil {
		t.Fatal("入力文字の欠落・順序変更・処理済み参照の残存があります")
	}

	single := tcell.NewEventKey(tcell.KeyRune, '日', tcell.ModShift)
	screen = &noteInputBatchScreen{Screen: &noteInputTestScreen{events: []tcell.Event{single}}}
	if screen.PollEvent() != single {
		t.Fatal("単独の通常入力が変更されました")
	}
}

// TestNoteInputBatchKeepsBracketedPasteは本来の貼り付け区間をそのまま返し、再度合成区間で囲まないことを検証する。
func TestNoteInputBatchKeepsBracketedPaste(t *testing.T) {
	text := noteTextKeys("abc\t日本語\n")
	events := make([]tcell.Event, 0, len(text)+2)
	events = append(events, tcell.NewEventPaste(true))
	events = append(events, text...)
	events = append(events, tcell.NewEventPaste(false))
	original := append([]tcell.Event(nil), events...)
	screen := &noteInputBatchScreen{Screen: &noteInputTestScreen{events: events}}
	for _, event := range original {
		if screen.PollEvent() != event {
			t.Fatal("既存の貼り付けイベントが変更されました")
		}
	}

	if screen.PollEvent() != nil || screen.pasting {
		t.Fatal("貼り付けの終了を処理できませんでした")
	}
}

// runNoteBatchTestEditorはシミュレーション画面で実際のtviewイベントループを実行し、描画回数と保存本文を返す。
// 終了が止まった場合もタイムアウトで検出し、実際の端末・クリップボード・保存データには触れない。
func runNoteBatchTestEditor(t *testing.T, body string, events []tcell.Event, batched bool) (string, int, *noteEditorUI) {
	t.Helper()
	var saved string
	var draws int
	editor := newNoteEditorUI("memo", body, func(text string) error { saved = text; return nil })
	simulation := tcell.NewSimulationScreen("UTF-8")
	var screen tcell.Screen = &noteInputTestScreen{Screen: simulation, events: events}
	if batched {
		screen = &noteInputBatchScreen{Screen: screen}
	}

	editor.app.SetScreen(screen)
	simulation.SetSize(80, 24)
	editor.app.SetAfterDrawFunc(func(tcell.Screen) { draws++ })
	done := make(chan error, 1)
	go func() { done <- editor.app.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		editor.app.Stop()
		t.Fatal("大量入力後の保存・終了が完了しませんでした")
	}

	return saved, draws, editor
}

// TestNoteInputBatchReducesUpdatesは10000文字以上の日本語・タブ入力を欠落なく保存し、再描画の削減を検証する。
func TestNoteInputBatchReducesUpdates(t *testing.T) {
	text := strings.Repeat("日本語abc\t", 1600)
	keys := noteTextKeys(text)
	keys = append(keys, tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone))
	saved, draws, _ := runNoteBatchTestEditor(t, "", keys, true)
	if saved != text {
		t.Fatal("連続入力の保存本文が一致しません")
	}

	if draws >= len([]rune(text))/10 {
		t.Fatalf("文字ごとの再描画が十分に削減されていません: %d", draws)
	}

	// 同一の短い入力で従来経路と比較し、時間の偶然ではなく実際の再描画削減を確認する。
	short := strings.Repeat("日本語abc", 100)
	keys = append(noteTextKeys(short), tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone))
	_, plainDraws, _ := runNoteBatchTestEditor(t, "", keys, false)
	keys = append(noteTextKeys(short), tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone))
	_, batchDraws, _ := runNoteBatchTestEditor(t, "", keys, true)
	if batchDraws*10 >= plainDraws {
		t.Fatalf("一括処理で再描画が減っていません: %d -> %d", plainDraws, batchDraws)
	}

	t.Logf("600文字の再描画: %d -> %d、11200文字: %d回", plainDraws, batchDraws, draws)
}

// TestNoteInputBatchMaintainsEditingは改行形式・移動・削除・中止と上限超過時の一括拒否を実イベントループで検証する。
func TestNoteInputBatchMaintainsEditing(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		keys             []tcell.Event
		save             bool
	}{
		{name: "crlf", body: "old\r\n", keys: noteTextKeys("ab\ncd"), want: "ab\r\ncdold\r\n", save: true},
		{name: "navigation", keys: append(noteTextKeys("ab"), tcell.NewEventKey(tcell.KeyLeft, 0, tcell.ModNone), tcell.NewEventKey(tcell.KeyRune, 'X', tcell.ModNone), tcell.NewEventKey(tcell.KeyBackspace2, 0, tcell.ModNone)), want: "ab", save: true},
		{name: "cancel", keys: noteTextKeys("abc"), want: "abc"},
		{name: "limit", body: strings.Repeat("x", maxNoteEditBytes-1), keys: noteTextKeys("AB"), want: strings.Repeat("x", maxNoteEditBytes-1), save: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			last := tcell.KeyEscape
			if tc.save {
				last = tcell.KeyCtrlS
			}

			keys := append([]tcell.Event(nil), tc.keys...)
			keys = append(keys, tcell.NewEventKey(last, 0, tcell.ModNone))
			if !tc.save {
				keys = append(keys, noteTextKeys(strings.Repeat("pending", 1000))...)
			}

			saved, _, editor := runNoteBatchTestEditor(t, tc.body, keys, true)
			if editor.area.GetText() != tc.want || editor.saved != tc.save || tc.save && saved != tc.want {
				t.Fatal("本文・保存・中止の結果が変わりました")
			}
		})
	}
}

// noteInitFailureScreenは端末初期化に失敗する画面を再現する。
type noteInitFailureScreen struct{ tcell.Screen }

// Initは画面作成失敗を返し、tviewが無視した場合もラッパーが保持するか検証可能にする。
func (noteInitFailureScreen) Init() error { return errors.New("test init failure") }

// TestNoteInputBatchKeepsInitializationErrorは画面初期化失敗が呼び出し元で検出可能なことを検証する。
func TestNoteInputBatchKeepsInitializationError(t *testing.T) {
	screen := &noteInputBatchScreen{Screen: noteInitFailureScreen{}}
	if err := screen.Init(); err == nil || fmt.Sprint(screen.initErr) != "test init failure" {
		t.Fatal("端末初期化の失敗が失われました")
	}
}
