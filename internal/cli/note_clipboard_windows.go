//go:build windows

package cli

import (
	"errors"

	"golang.org/x/sys/windows"
)

var (
	noteClipboardUser32   = windows.NewLazySystemDLL("user32.dll")
	noteClipboardKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	noteOpenClipboard     = noteClipboardUser32.NewProc("OpenClipboard")
	noteCloseClipboard    = noteClipboardUser32.NewProc("CloseClipboard")
	noteGetClipboardData  = noteClipboardUser32.NewProc("GetClipboardData")
	noteGlobalSize        = noteClipboardKernel32.NewProc("GlobalSize")
	noteGlobalLock        = noteClipboardKernel32.NewProc("GlobalLock")
	noteGlobalUnlock      = noteClipboardKernel32.NewProc("GlobalUnlock")
)

// platformNoteClipboardReaderはWindowsだけでOSクリップボードの直接取得を有効にする。
// 生成時にはAPIを呼ばず、F2による明示操作まで内容を読み取らない。
func platformNoteClipboardReader() func() (string, error) { return readWindowsNoteClipboard }

// readWindowsNoteClipboardはCF_UNICODETEXTだけを取得し、キーイベント列へ変換せず1回の貼り付けへ渡す。
// クリップボードへ書き込まず、アプリ内クリップボード・ファイル・認証キャッシュにも保存しない。
func readWindowsNoteClipboard() (string, error) {
	return readNoteClipboard(noteClipboardOps{
		open: openNoteClipboard, close: closeNoteClipboard, data: getNoteClipboardData,
		size: sizeNoteClipboard, lock: lockNoteClipboard, copyMemory: copyNoteClipboard, unlock: unlockNoteClipboard,
	})
}

// noteClipboardResultはハンドル・サイズ・BOOLを返すAPIのゼロ値を失敗として扱う。
// Windowsが追加エラーを返さない場合も、成功したように扱わない。
func noteClipboardResult(value uintptr, callErr error) (uintptr, error) {
	if value != 0 {
		return value, nil
	}

	if callErr == nil || callErr == windows.ERROR_SUCCESS {
		return 0, errors.New("WindowsのクリップボードAPIが失敗しました")
	}

	return 0, callErr
}

// openNoteClipboardは現在のタスクで読取用に開く。EmptyClipboardは呼ばず、元の内容と所有者を保持する。
func openNoteClipboard() error {
	value, _, err := noteOpenClipboard.Call(0)
	_, err = noteClipboardResult(value, err)
	return err
}

// closeNoteClipboardは同じOSスレッドで開いたクリップボードを閉じる。
func closeNoteClipboard() error {
	value, _, err := noteCloseClipboard.Call()
	_, err = noteClipboardResult(value, err)
	return err
}

// getNoteClipboardDataはUnicodeテキスト形式のOS所有ハンドルを取得する。取得したハンドルの解放や変更はしない。
func getNoteClipboardData() (uintptr, error) {
	const unicodeText = 13 // Windows標準クリップボード形式CF_UNICODETEXT。
	value, _, err := noteGetClipboardData.Call(unicodeText)
	return noteClipboardResult(value, err)
}

// sizeNoteClipboardはOS領域のサイズを取得し、呼び出し元が割り当て・読取前に上限を確認できるようにする。
func sizeNoteClipboard(handle uintptr) (uintptr, error) {
	value, _, err := noteGlobalSize.Call(handle)
	return noteClipboardResult(value, err)
}

// lockNoteClipboardはコピーが終わるまでOS所有領域の移動を抑え、アドレスを返す。
func lockNoteClipboard(handle uintptr) (uintptr, error) {
	value, _, err := noteGlobalLock.Call(handle)
	return noteClipboardResult(value, err)
}

// copyNoteClipboardは現在プロセスにマップされたOS領域だけを、サイズ検証済みのバッファへコピーする。
// 生のポインタをGoから参照せず、読めない領域や部分読取をエラーとして拒否する。別プロセスは開かない。
func copyNoteClipboard(address uintptr, data []byte) error {
	var read uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), address, &data[0], uintptr(len(data)), &read); err != nil {
		return err
	}

	if read != uintptr(len(data)) {
		return errors.New("クリップボードのデータを最後まで読み取れませんでした")
	}

	return nil
}

// unlockNoteClipboardはGlobalLockと対応する解除を行う。戻り値ゼロかつNO_ERRORも正常終了として扱う。
// ハンドル自体はOS所有なので、GlobalFreeは呼ばない。
func unlockNoteClipboard(handle uintptr) error {
	value, _, err := noteGlobalUnlock.Call(handle)
	if value == 0 && err != windows.ERROR_SUCCESS {
		return err
	}

	return nil
}
