//go:build !windows

package cli

// prepareNoteEditorScreenはmacOS・Linuxではtviewの通常の画面選択と貼り付け処理を利用する。
func prepareNoteEditorScreen(_ *noteEditorUI) error { return nil }
