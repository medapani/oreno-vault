package cli

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type noteEditorUI struct {
	app           *tview.Application
	area          *noteEditorArea
	status        *tview.TextView
	readClipboard func() (string, error)
	save          func(string) error
	saved         bool
	lines         int
	newline       string
}

// noteEditorAreaはキーボードとは別経路の貼り付けにも、挿入前の上限検証を適用する。
type noteEditorArea struct {
	*tview.TextArea
	allowInsert func(string) bool
}

// noteCursorScreenはTextAreaが計算したカーソル位置を記録し、スクロールや全角文字の座標計算を共有する。
type noteCursorScreen struct {
	tcell.Screen
	x, y    int
	visible bool
}

// ShowCursorはTextAreaが求めたカーソル座標と表示状態を記録し、実際の画面にも表示要求を伝える。
func (s *noteCursorScreen) ShowCursor(x, y int) {
	s.x, s.y, s.visible = x, y, true
	s.Screen.ShowCursor(x, y)
}

// HideCursorは記録したカーソルの可視状態を解除し、実際の画面にも非表示要求を伝える。
func (s *noteCursorScreen) HideCursor() {
	s.visible = false
	s.Screen.HideCursor()
}

// Drawは端末の既定カーソルが見えにくい場合も、入力位置を黄色いブロックで常時示す。
func (a *noteEditorArea) Draw(screen tcell.Screen) {
	if a.HasFocus() {
		// 描画領域が狭くTextAreaが途中で戻っても、前フレームのカーソルを残さない。
		screen.HideCursor()
	}

	cursor := &noteCursorScreen{Screen: screen}
	a.TextArea.Draw(cursor)
	if !a.HasFocus() || !cursor.visible {
		return
	}

	width, height := screen.Size()
	if cursor.x < 0 || cursor.y < 0 || cursor.x >= width || cursor.y >= height {
		screen.HideCursor()
		return
	}

	// 表示スタイルだけを変更し、本文の文字・結合文字・全角文字の幅はそのまま維持する。
	character, combining, style, _ := screen.GetContent(cursor.x, cursor.y)
	if character == 0 {
		character = ' '
	}

	style = style.Foreground(tcell.ColorBlack).Background(tcell.ColorYellow).Reverse(false)
	screen.SetContent(cursor.x, cursor.y, character, combining, style)
	screen.SetCursorStyle(tcell.CursorStyleSteadyBlock, tcell.ColorYellow)
	screen.ShowCursor(cursor.x, cursor.y)
}

// PasteHandlerはキーボードと別経路で届く貼り付けを、容量・行数・文字検証に通してからTextAreaへ渡す。
// 不適合な入力は途中で切らず全体を拒否する。
func (a *noteEditorArea) PasteHandler() func(string, func(tview.Primitive)) {
	return func(text string, focus func(tview.Primitive)) {
		if a.allowInsert(text) {
			a.TextArea.PasteHandler()(text, focus)
		}
	}
}

// runNoteEditorは端末編集アプリを起動し、保存完了の有無と画面の起動・終了エラーを返す。終了時は表示領域を空にするが、
// 文字列やUndo履歴を含む全コピーの確実な消去は保証しない。
func runNoteEditor(name, text string, save func(string) error) (bool, error) {
	editor := newNoteEditorUI(name, text, save)
	defer editor.area.SetText("", false)

	if err := prepareNoteEditorScreen(editor); err != nil {
		return false, fmt.Errorf("メモの編集画面を開けません: %w", err)
	}

	if err := editor.app.Run(); err != nil {
		return false, fmt.Errorf("メモの編集画面を開けません: %w", err)
	}

	return editor.saved, nil
}

// newNoteEditorUIは本文をそのまま保持するエリアと、保存・中止・入力上限の操作を組み立てる。
func newNoteEditorUI(name, text string, save func(string) error) *noteEditorUI {
	editor := &noteEditorUI{
		readClipboard: platformNoteClipboardReader(),
		app:           tview.NewApplication(),
		status:        tview.NewTextView(),
		save:          save,
		lines:         strings.Count(text, "\n") + 1,
		newline:       "\n",
	}
	if strings.Contains(text, "\r\n") && !strings.Contains(strings.ReplaceAll(text, "\r\n", ""), "\n") {
		editor.newline = "\r\n"
	}

	editor.area = &noteEditorArea{TextArea: tview.NewTextArea().SetText(text, false), allowInsert: editor.allowInsert}
	editor.area.SetBorder(true).SetTitle("メモ編集: " + tview.Escape(name))
	editor.area.SetChangedFunc(func() {
		editor.lines = strings.Count(editor.area.GetText(), "\n") + 1
		editor.showStatus("")
	})
	editor.area.SetInputCapture(editor.handleKey)
	editor.showStatus("")

	layout := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(editor.area, 0, 1, true).
		AddItem(editor.status, 3, 0, false)
	editor.app.SetRoot(layout, true).SetFocus(editor.area).EnablePaste(true)

	return editor
}

// showStatusは保存・中止の操作と編集上限、必要に応じた入力・保存エラーをステータス領域へ表示する。
func (e *noteEditorUI) showStatus(message string) {
	hint := "Ctrl+S: 保存  Esc / Ctrl+C: 中止  矢印: 移動  Ctrl+Z: 元に戻す\n"
	if e.readClipboard != nil {
		hint += "F2: 直接貼り付け  "
	}
	hint += "本文は1MiB・10000行まで。"
	if message != "" {
		hint += "\n" + message
	}

	e.status.SetText(hint)
}

// allowInsertは選択範囲を差し引いてから判定し、上限超過の入力を切り捨てず丸ごと拒否する。
func (e *noteEditorUI) allowInsert(text string) bool {
	selected := ""
	if e.area.HasSelection() {
		selected, _, _ = e.area.GetSelection()
	}

	nextBytes := e.area.GetTextLength() - len(selected) + len(text)
	nextLines := e.lines - strings.Count(selected, "\n") + strings.Count(text, "\n")
	if nextBytes > maxNoteEditBytes || nextLines > maxNoteEditLines {
		e.showStatus("入力を取り消しました。本文1MiB・10000行の上限を超えています。")
		return false
	}

	if err := validateNoteEditText(text); err != nil {
		e.showStatus(err.Error())
		return false
	}

	return true
}

// handleKeyは保存・中止・改行・通常入力・貼り付けのキーを処理し、挿入前と保存前の検証を適用する。
// 保存失敗時は画面と編集内容を維持し、利用者が再試行できるようにする。
func (e *noteEditorUI) handleKey(event *tcell.EventKey) *tcell.EventKey {
	switch event.Key() {
	case tcell.KeyF2:
		if e.readClipboard == nil || event.Modifiers() != tcell.ModNone {
			return event
		}

		e.pasteSystemClipboard()
		return nil
	case tcell.KeyCtrlS:
		text := e.area.GetText()
		if err := validateNoteEditText(text); err != nil {
			e.showStatus(err.Error())
			return nil
		}

		// 保存が失敗したときは画面を閉じず、利用者の編集内容を保持する。
		if err := e.save(text); err != nil {
			e.showStatus("保存エラー: " + err.Error())
			return nil
		}

		e.saved = true
		e.app.Stop()
		return nil
	case tcell.KeyEscape, tcell.KeyCtrlC:
		e.app.Stop()
		return nil
	case tcell.KeyEnter:
		e.area.PasteHandler()(e.newline, func(tview.Primitive) {})
		return nil
	case tcell.KeyRune:
		// Altによる単語移動など、文字を挿入しない操作は本文の上限で妨げない。
		if event.Modifiers()&tcell.ModAlt != 0 {
			return event
		}

		if !e.allowInsert(string(event.Rune())) {
			return nil
		}
	case tcell.KeyTab:
		if !e.allowInsert("\t") {
			return nil
		}
	case tcell.KeyCtrlV:
		if !e.allowInsert(e.area.GetClipboardText()) {
			return nil
		}
	}

	return event
}
