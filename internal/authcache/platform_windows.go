//go:build windows

package authcache

import (
	"fmt"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// configureChildはコンソール非表示と新しいプロセスグループを設定し、親のCtrl+Cから補助プロセスを切り離す。
// 秘密の送受信には別途継承した匿名パイプを使う。
func configureChild(cmd *exec.Cmd) {
	// コンソールを新設せず、呼び出し元のCtrl+Cから補助プロセスを切り離す。
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
}

// restrictCrashReportingはWERのヒープ収集を抑制してエラーダイアログを無効化し、パスワードの意図しない記録を減らす。
// 管理者のダンプ取得やLocalDumps設定による収集の阻止までは保証しない。
func restrictCrashReporting() error {
	// WERのヒープ収集を抑制する。管理者によるダンプ採取やLocalDumpsの無効化は保証しない。
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("WerSetFlags")
	if err := proc.Find(); err != nil {
		return err
	}

	const noHeap = 0x00000001
	result, _, _ := proc.Call(noHeap)
	// HRESULTは下位32ビットを使い、最上位ビットが立っていれば失敗を示す。
	code := uint32(result & 0xffffffff)
	if code&0x80000000 != 0 {
		return fmt.Errorf("認証キャッシュのヒープ収集抑制を設定できません: HRESULT 0x%08x", code)
	}

	windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX | windows.SEM_NOOPENFILEERRORBOX)
	return nil
}
