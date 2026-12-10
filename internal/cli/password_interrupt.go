package cli

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// passwordInterruptedは中断シグナルを保持し、確認入力や後片付けのエラーで包まれても終了コードを維持する。
type passwordInterrupted struct{ signal os.Signal }

// Errorは秘密の入力内容を含めず、中断された理由だけを返す。
func (e *passwordInterrupted) Error() string {
	return fmt.Sprintf("パスワード入力を中断しました（%s）", e.signal)
}

// ExitCodeは通常失敗を1、パスワード入力のシグナル中断を128+シグナル番号として返す。
// mainがRunの後片付けを終えてから終了できるようにし、入力処理内ではos.Exitを呼ばない。
func ExitCode(err error) int {
	if err == nil {
		return 0
	}

	var interrupted *passwordInterrupted
	if errors.As(err, &interrupted) {
		if number, ok := interrupted.signal.(syscall.Signal); ok {
			return 128 + int(number)
		}
	}

	return 1
}
