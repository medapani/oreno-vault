//go:build darwin || linux || windows

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

// fakePasswordInputは秘密入力と後片付けを実端末なしで再現する。
type fakePasswordInput struct {
	chunks     [][]byte
	readErr    error
	restoreErr error
	discardErr error
	calls      []string
}

// nextは入力片を返し、尽きた後は指定のエラーまたはEOFを返す。
func (in *fakePasswordInput) next() ([]byte, error) {
	if len(in.chunks) > 0 {
		data := in.chunks[0]
		in.chunks = in.chunks[1:]
		return data, nil
	}

	if in.readErr != nil {
		return nil, in.readErr
	}
	return nil, io.EOF
}

// discardは中断時の入力破棄を記録する。
func (in *fakePasswordInput) discard() error {
	in.calls = append(in.calls, "discard")
	return in.discardErr
}

// restoreは設定復元を記録し、復元失敗も再現する。
func (in *fakePasswordInput) restore() error {
	in.calls = append(in.calls, "restore")
	return in.restoreErr
}

// TestHiddenPasswordInputは非表示設定後のプロンプト、UTF-8削除、上限・EOF・読取失敗と復元を検証する。
func TestHiddenPasswordInput(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		readErr           error
		fail              bool
	}{
		{name: "unicode", input: "日本語😀pass\n", want: "日本語😀pass"},
		{name: "erase_rune", input: "a😀\bb\n", want: "ab"},
		{name: "limit", input: strings.Repeat("x", 1024) + "\n", want: strings.Repeat("x", 1024)},
		{name: "too_long", input: strings.Repeat("x", 1025) + "\n", fail: true},
		{name: "eof_partial", input: "password", want: "password"},
		{name: "eof_empty", fail: true},
		{name: "read_failure", input: "partial", readErr: io.ErrUnexpectedEOF, fail: true},
		{name: "control_c", input: "partial\x03", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &fakePasswordInput{chunks: [][]byte{[]byte(tc.input)}, readErr: tc.readErr}
			opened := false
			value, err := readHiddenPassword(func() (passwordInput, error) { opened = true; return in, nil }, func() error {
				if !opened {
					t.Fatal("非表示設定の前にプロンプトを出しました")
				}
				return nil
			})
			defer clear(value)
			if (err != nil) != tc.fail || string(value) != tc.want {
				t.Fatal("入力結果が不正です", err)
			}
			if len(in.calls) == 0 || in.calls[len(in.calls)-1] != "restore" {
				t.Fatal("元の設定を復元しません", in.calls)
			}
		})
	}
}

// TestHiddenPasswordCleanupFailureは設定途中・プロンプト・復元の失敗でも復元を試み、秘密を返さないことを確認する。
func TestHiddenPasswordCleanupFailure(t *testing.T) {
	for _, stage := range []string{"setup", "prompt", "restore"} {
		t.Run(stage, func(t *testing.T) {
			in := &fakePasswordInput{chunks: [][]byte{[]byte("password\n")}}
			if stage == "restore" {
				in.restoreErr = errors.New("test restore failure")
			}
			value, err := readHiddenPassword(func() (passwordInput, error) {
				if stage == "setup" {
					return in, errors.New("test setup failure")
				}
				return in, nil
			}, func() error {
				if stage == "prompt" {
					return io.ErrClosedPipe
				}
				return nil
			})
			if err == nil || value != nil || !strings.Contains(strings.Join(in.calls, ","), "restore") {
				t.Fatal("失敗時に秘密を返したか、復元を省略しました", err, in.calls)
			}
		})
	}
}

// TestHiddenPasswordPendingSignalは復元後に保留中の中断も成功扱いせず、秘密の消去と入力破棄を確認する。
func TestHiddenPasswordPendingSignal(t *testing.T) {
	value := []byte("password")
	backing := value
	var result error
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	in := &fakePasswordInput{}
	finishPasswordInput(in, signals, &value, &result)
	if value != nil || ExitCode(result) != 143 || strings.Join(in.calls, ",") != "restore,discard" || !bytes.Equal(backing, make([]byte, len(backing))) {
		t.Fatal("保留シグナルを成功扱いしたか秘密を消去しません", result, in.calls)
	}
}

// TestPasswordExitCodeは後片付けで包まれた中断も終了コードを維持することを確認する。
func TestPasswordExitCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{nil, 0}, {io.EOF, 1}, {&passwordInterrupted{signal: os.Interrupt}, 130},
		{errors.Join(io.ErrClosedPipe, &passwordInterrupted{signal: syscall.SIGTERM}), 143},
	} {
		if got := ExitCode(tc.err); got != tc.code {
			t.Fatal("終了コードが不正です", got, tc.code)
		}
	}
}
