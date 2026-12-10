//go:build !windows

package cli

// platformNoteClipboardReaderはmacOS・Linuxで従来の端末貼り付けを使い、Windows専用のF2操作を登録しない。
func platformNoteClipboardReader() func() (string, error) { return nil }
