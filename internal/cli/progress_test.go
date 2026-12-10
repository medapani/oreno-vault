package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestTransferProgressWaitsForCompletionは全バイト転送後の認証失敗を成功表示にしないことを確認する。
func TestTransferProgressWaitsForCompletion(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var out bytes.Buffer
		p := &transferProgress{out: &out, label: "取得", total: 4}
		verifyErr := errors.New("テスト用の認証失敗")
		err := p.run(func(p *transferProgress) error {
			if _, err := p.writer(io.Discard).Write([]byte("memo")); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "確定中") || strings.Contains(out.String(), "100%") {
				t.Fatalf("確定前の状態を区別できません: %q", out.String())
			}
			if fail {
				return verifyErr
			}
			return nil
		})

		if fail {
			if !errors.Is(err, verifyErr) || !strings.Contains(out.String(), "エラー") || strings.Contains(out.String(), "100%") {
				t.Fatalf("認証失敗を完了として扱いました: %v %q", err, out.String())
			}
		} else if err != nil || !strings.Contains(out.String(), "100%") || !strings.HasSuffix(strings.TrimRight(out.String(), " \n"), "完了") {
			t.Fatalf("成功を表示しませんでした: %v %q", err, out.String())
		}
	}
}

// TestTransferProgressUnknownSizeは総量の不明な入力で割合を出さず、本文を変えないことを検証する。
func TestTransferProgressUnknownSize(t *testing.T) {
	var out bytes.Buffer
	p := &transferProgress{out: &out, label: "登録", total: unknownTransferSize}
	err := p.run(func(p *transferProgress) error {
		got, err := io.ReadAll(p.reader(strings.NewReader("tarの内容")))
		if string(got) != "tarの内容" {
			t.Fatalf("入力が変わりました: %q", got)
		}
		return err
	})
	if err != nil || !strings.Contains(out.String(), "12B") || strings.Contains(out.String(), "%") {
		t.Fatalf("総量不明時の進捗が不正です: %v %q", err, out.String())
	}
}

// TestTransferProgressSkipsNonTerminalは標準エラーを端末以外へ出す場合に進捗を抑制する。
func TestTransferProgressSkipsNonTerminal(t *testing.T) {
	var out bytes.Buffer
	err := trackTransfer(&out, "取得", 4, func(p *transferProgress) error {
		if p != nil {
			t.Fatal("端末以外で進捗を有効にしました")
		}
		return nil
	})
	if err != nil || out.Len() != 0 {
		t.Fatalf("端末以外に進捗を出力しました: %v %q", err, out.String())
	}
}
