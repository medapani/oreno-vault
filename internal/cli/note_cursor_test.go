package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// cursorTestEditorはシミュレーション画面にメモ編集欄を作り、
// 端末実機なしでカーソルの位置と描画属性を検査できるようにする。
func cursorTestEditor(t *testing.T, text string) (*noteEditorUI, tcell.SimulationScreen) {
	t.Helper()
	editor := newNoteEditorUI("memo", text, func(string) error { return nil })
	screen := tcell.NewSimulationScreen("UTF-8")
	editor.app.SetScreen(screen)
	screen.SetSize(80, 24)
	t.Cleanup(screen.Fini)
	editor.app.ForceDraw()

	return editor, screen
}

// assertNoteCursorVisibleはカーソルが編集領域内にあり、端末設定に依存しない黄色い強調表示も描かれていることを確認する。
func assertNoteCursorVisible(t *testing.T, editor *noteEditorUI, screen tcell.SimulationScreen) (int, int) {
	t.Helper()
	x, y, visible := screen.GetCursor()
	left, top, width, height := editor.area.GetInnerRect()
	if !visible || x < left || x >= left+width || y < top || y >= top+height {
		t.Fatalf("入力位置のカーソルが編集領域内に表示されていません: %d,%d visible=%v", x, y, visible)
	}

	_, _, style, _ := screen.GetContent(x, y)
	foreground, background, _ := style.Decompose()
	if foreground != tcell.ColorBlack || background != tcell.ColorYellow {
		t.Fatal("端末の設定に依存しないカーソルの強調表示がありません", foreground, background)
	}

	return x, y
}

// TestNoteEditorCursorVisibleAndFollowsInputは通常文字・全角文字の入力と矢印移動へカーソルが追従し、
// 古い強調表示が残らず本文も変わらないことを検証する。
func TestNoteEditorCursorVisibleAndFollowsInput(t *testing.T) {
	editor, screen := cursorTestEditor(t, "")
	x, y := assertNoteCursorVisible(t, editor, screen)

	handler := editor.area.InputHandler()
	handler(tcell.NewEventKey(tcell.KeyRune, 'A', tcell.ModNone), func(tview.Primitive) {})
	editor.app.ForceDraw()
	nextX, nextY := assertNoteCursorVisible(t, editor, screen)
	if nextX != x+1 || nextY != y {
		t.Fatal("入力後のカーソル位置が正しくありません", nextX, nextY)
	}

	_, _, oldStyle, _ := screen.GetContent(x, y)
	_, background, _ := oldStyle.Decompose()
	if background == tcell.ColorYellow {
		t.Fatal("移動前のカーソル表示が残っています")
	}

	handler(tcell.NewEventKey(tcell.KeyRune, '日', tcell.ModNone), func(tview.Primitive) {})
	editor.app.ForceDraw()
	wideX, _ := assertNoteCursorVisible(t, editor, screen)
	if wideX != nextX+2 {
		t.Fatal("全角文字の入力位置へ追従しませんでした", wideX)
	}

	handler(tcell.NewEventKey(tcell.KeyLeft, 0, tcell.ModNone), func(tview.Primitive) {})
	editor.app.ForceDraw()
	leftX, _ := assertNoteCursorVisible(t, editor, screen)
	character, _, _, width := screen.GetContent(leftX, y)
	if leftX != nextX || character != '日' || width != 2 {
		t.Fatal("矢印移動で全角文字が欠落・分断されました", leftX, character, width)
	}

	if editor.area.GetText() != "A日" {
		t.Fatal("カーソルの描画で本文が変わりました")
	}
}

// TestNoteEditorCursorPreservesCombiningCharactersは入力位置の強調描画が結合文字を欠落させないことを検証する。
func TestNoteEditorCursorPreservesCombiningCharacters(t *testing.T) {
	editor, screen := cursorTestEditor(t, "e\u0301x")
	x, y := assertNoteCursorVisible(t, editor, screen)
	character, combining, _, _ := screen.GetContent(x, y)
	if character != 'e' || !slices.Equal(combining, []rune{'\u0301'}) || editor.area.GetText() != "e\u0301x" {
		t.Fatal("カーソルの描画で結合文字を失いました", character, combining)
	}
}

// TestNoteEditorCursorTracksScrollingAndResizeはスクロールや画面サイズ変更へカーソルが追従し、
// 編集領域が消えた場合はカーソルも隠すことを確認する。
func TestNoteEditorCursorTracksScrollingAndResize(t *testing.T) {
	editor, screen := cursorTestEditor(t, strings.Repeat("line\n", 100))
	handler := editor.area.InputHandler()
	for range 60 {
		handler(tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone), func(tview.Primitive) {})
		editor.app.ForceDraw()
	}
	assertNoteCursorVisible(t, editor, screen)

	screen.SetSize(24, 8)
	editor.app.ForceDraw()
	assertNoteCursorVisible(t, editor, screen)

	screen.SetSize(1, 1)
	editor.app.ForceDraw()
	if _, _, visible := screen.GetCursor(); visible {
		t.Fatal("編集領域がない画面にカーソルが残っています")
	}
}

// TestNoteEditorCursorHiddenWhenUnfocusedは編集欄からフォーカスを外した場合、
// 端末カーソルと黄色い強調表示の両方が残らないことを検証する。
func TestNoteEditorCursorHiddenWhenUnfocused(t *testing.T) {
	editor, screen := cursorTestEditor(t, "text")
	x, y := assertNoteCursorVisible(t, editor, screen)
	editor.app.SetFocus(nil)
	editor.app.ForceDraw()
	if _, _, visible := screen.GetCursor(); visible {
		t.Fatal("フォーカスのない編集欄にカーソルが残っています")
	}

	_, _, style, _ := screen.GetContent(x, y)
	_, background, _ := style.Decompose()
	if background == tcell.ColorYellow {
		t.Fatal("フォーカスを外しても入力位置の強調表示が残っています")
	}
}
