//go:build windows

package cli

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

type console struct {
	input, output *os.File
	inputMode     *uint32
}

// openTerminalは標準入力とは別にCONIN$とCONOUT$を開き、設定・非表示パスワード入力とUnicode出力に使う。
// 出力側も読み取り権限を付け、Goのコンソール判定を可能にする。
func openTerminal() (*console, error) {
	input, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}

	// GetConsoleModeには読み取り権限も必要。Goがコンソールを認識し、Unicodeで出力できるようにする。
	output, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		input.Close()
		return nil, err
	}

	return &console{input: input, output: output}, nil
}

// Readは通常の対話入力を行単位・エコーありに整えてから読み、標準入力のリダイレクトを消費しない。
// シェルから生入力モードを継承するとEnterがLFにならず、LFを待つ確認処理が終わらないため明示する。
// パスワード入力はFdから別途モードを管理するので、この処理を経由せず非表示のまま扱う。
func (c *console) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	if c.inputMode == nil {
		if err := c.enableLineInput(); err != nil {
			return 0, err
		}
	}

	return c.input.Read(b)
}

// enableLineInputは通常の行入力・文字表示・制御文字処理を有効にし、VT入力を無効にする。
// 元の設定は成功時だけ保持し、Closeで復元する。キー入力の読み捨てや別行の先読みは行わない。
func (c *console) enableLineInput() error {
	handle := windows.Handle(c.input.Fd())
	var original uint32
	if err := windows.GetConsoleMode(handle, &original); err != nil {
		return err
	}

	mode := original | windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT
	mode &^= windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(handle, mode); err != nil {
		return err
	}

	c.inputMode = &original
	return nil
}

// Writeはコンソール出力ハンドルへ書き、GoのUnicode対応出力を利用する。
func (c *console) Write(b []byte) (int, error) { return c.output.Write(b) }

// Fdは非表示パスワード入力などに使う入力コンソールのハンドルを返す。
func (c *console) Fd() uintptr { return c.input.Fd() }

// Closeは通常入力で変更したモードを復元してから両コンソールを閉じ、復元・終了の失敗を返す。
// 変更していないパスワード専用ハンドルでは復元せず、ReadPassword自身の非表示制御に委ねる。
func (c *console) Close() error {
	var restoreErr error
	if c.inputMode != nil {
		restoreErr = windows.SetConsoleMode(windows.Handle(c.input.Fd()), *c.inputMode)
	}

	inputErr := c.input.Close()
	outputErr := c.output.Close()
	return errors.Join(restoreErr, inputErr, outputErr)
}
