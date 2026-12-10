//go:build windows

package cli

import "github.com/gdamore/tcell/v2"

// prepareNoteEditorScreenはWindowsのネイティブ画面を連続文字入力の一括処理で包み、初期化の失敗も呼び出し元へ返す。
func prepareNoteEditorScreen(editor *noteEditorUI) error {
	screen, err := tcell.NewScreen()
	if err != nil {
		return err
	}

	batched := &noteInputBatchScreen{Screen: screen}
	editor.app.SetScreen(batched)
	if batched.initErr != nil {
		batched.Fini()
		return batched.initErr
	}

	// SetScreenを事前指定するとRunの既定設定を通らないため、通常と同じマウス・貼り付け設定を適用する。
	batched.DisableMouse()
	batched.EnablePaste()

	return nil
}
