package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"oreno-vault/internal/vault"
)

// noteEditTestStoreは一時領域に空のVaultを初期化し、各編集試験が必要な本文を登録するためのStoreを返す。
func noteEditTestStore(t *testing.T) *vault.Store {
	t.Helper()
	cli := newTestCLI(t)
	cli.must("", "init")
	key, err := loadKey(cli.key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	store, err := vault.Open(cli.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.Unlock([]byte("abcdef"), key); err != nil {
		t.Fatal(err)
	}

	return store
}

// TestNoteEditPreloadsExistingTextAndPreservesCancellationは既存本文の読み込み・変更保存を検証し、
// 中止や変更なしの保存では内容と更新日時を維持することを確認する。
func TestNoteEditPreloadsExistingTextAndPreservesCancellation(t *testing.T) {
	store := noteEditTestStore(t)
	original := "日本語のメモ\r\n\t既存の本文😀\r\n"
	if err := store.Put("memo", "note", strings.NewReader(original), false); err != nil {
		t.Fatal(err)
	}

	for _, action := range []string{"cancel", "unchanged", "save"} {
		t.Run(action, func(t *testing.T) {
			before, err := store.Entry("memo")
			if err != nil {
				t.Fatal(err)
			}
			clear(before.Key)

			var message bytes.Buffer
			err = editNote(store, "memo", true, &message, func(name, text string, save func(string) error) (bool, error) {
				if name != "memo" || text != original {
					t.Fatal("既存本文が正しく読み込まれていません", name, text)
				}
				switch action {
				case "cancel":
					return false, nil
				case "unchanged":
					return true, save(text)
				default:
					return true, save(text + "追記\r\n")
				}
			})
			if err != nil {
				t.Fatal(err)
			}

			after, err := store.Entry("memo")
			if err != nil {
				t.Fatal(err)
			}
			var actual bytes.Buffer
			if err := store.CopyTo(after, &actual); err != nil {
				t.Fatal(err)
			}

			expected := original
			if action == "save" {
				expected += "追記\r\n"
			}
			if actual.String() != expected {
				t.Fatalf("保存結果が違います: %q", actual.String())
			}
			if action != "save" && (after.Object != before.Object || !after.Updated.Equal(before.Updated)) {
				t.Fatal("中止または変更なしでデータが書き換えられました")
			}
		})
	}
}

// TestNoteEditRejectsNonNotesAndOversizedBodyは通常ファイルの登録と1MiBを超えるメモを、
// 編集画面を開く前に拒否することを検証する。
func TestNoteEditRejectsNonNotesAndOversizedBody(t *testing.T) {
	store := noteEditTestStore(t)
	for _, test := range []struct{ name, kind, body string }{
		{"attachment", "file", "file body"},
		{"large", "note", strings.Repeat("x", maxNoteEditBytes+1)},
	} {
		if err := store.Put(test.name, test.kind, strings.NewReader(test.body), false); err != nil {
			t.Fatal(err)
		}

		opened := false
		err := editNote(store, test.name, true, &bytes.Buffer{}, func(string, string, func(string) error) (bool, error) { opened = true; return false, nil })
		if err == nil || opened {
			t.Fatal("編集できない登録で画面を開きました", test.name, err)
		}
	}
}

// TestNoteEditCanCreateNewNoteは未登録名の編集画面が空で始まり、保存でメモを作れることを確認する。
func TestNoteEditCanCreateNewNote(t *testing.T) {
	store := noteEditTestStore(t)
	err := editNote(store, "new", false, &bytes.Buffer{}, func(_ string, text string, save func(string) error) (bool, error) {
		if text != "" {
			t.Fatal("新規メモが空ではありません")
		}
		return true, save("new body")
	})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := store.Entry("new")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := store.CopyTo(entry, &out); err != nil || out.String() != "new body" {
		t.Fatal(out.String(), err)
	}
}

// TestNoteEditorKeepsTextWhenSaveFailsは本文を変形せず表示・保存でき、
// 保存エラー後も編集内容を失わず再試行できることを検証する。
func TestNoteEditorKeepsTextWhenSaveFails(t *testing.T) {
	original := "既存の本文\n\tタブを維持😀\n"
	fail := true
	editor := newNoteEditorUI("memo", original, func(text string) error {
		if text != original {
			t.Fatal("表示・保存時に本文が変わりました")
		}
		if fail {
			return errors.New("test save error")
		}
		return nil
	})
	if editor.area.GetText() != original {
		t.Fatal("本文をそのまま読み込めませんでした")
	}

	editor.handleKey(tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone))
	if editor.saved || editor.area.GetText() != original || !strings.Contains(editor.status.GetText(false), "test save error") {
		t.Fatal("保存失敗時に編集内容が失われました")
	}

	fail = false
	editor.handleKey(tcell.NewEventKey(tcell.KeyCtrlS, 0, tcell.ModNone))
	if !editor.saved {
		t.Fatal("再試行で保存できませんでした")
	}
}

// TestNoteEditorSaveAndCancelKeysはCtrl+Sでのみ保存を行い、EscとCtrl+Cでは保存せず画面を終えることを検証する。
func TestNoteEditorSaveAndCancelKeys(t *testing.T) {
	for _, key := range []tcell.Key{tcell.KeyEscape, tcell.KeyCtrlC} {
		called := false
		editor := newNoteEditorUI("memo", "original", func(string) error { called = true; return nil })
		editor.handleKey(tcell.NewEventKey(key, 0, tcell.ModNone))
		if called || editor.saved {
			t.Fatal("中止キーで保存しました", key)
		}
	}
}

// TestNoteEditorLimitsAndSelectionReplacementは容量と行数の超過入力を全体として拒否し、
// 選択範囲の置換では差し引き後の容量を使うことを確認する。
func TestNoteEditorLimitsAndSelectionReplacement(t *testing.T) {
	body := strings.Repeat("x", maxNoteEditBytes)
	editor := newNoteEditorUI("memo", body, func(string) error { return nil })
	if editor.allowInsert("y") {
		t.Fatal("本文サイズの上限を超えて入力できました")
	}

	// 選択した本文を差し引けば、上限ちょうどの全文貼り替えも許可できる。
	editor.area.Select(0, len(body))
	editor.area.PasteHandler()(strings.Repeat("y", maxNoteEditBytes), func(tview.Primitive) {})
	if editor.area.GetText() != strings.Repeat("y", maxNoteEditBytes) {
		t.Fatal("選択範囲の置き換えで上限ちょうどの本文が欠落しました")
	}

	before := editor.area.GetText()
	editor.area.PasteHandler()("extra", func(tview.Primitive) {})
	if editor.area.GetText() != before || !strings.Contains(editor.status.GetText(false), "上限") {
		t.Fatal("上限超過の貼り付けを無言で切り捨てました")
	}

	lines := strings.Repeat("line\n", maxNoteEditLines-1)
	lineEditor := newNoteEditorUI("memo", lines, func(string) error { return nil })
	if lineEditor.allowInsert("\n") {
		t.Fatal("行数の上限を超えて入力できました")
	}
}

// TestNoteEditorEnterPreservesCRLFは既存本文がCRLFのみの場合、Enterでも同じ改行を挿入し、混在を作らないことを確認する。
func TestNoteEditorEnterPreservesCRLF(t *testing.T) {
	editor := newNoteEditorUI("memo", "first\r\n", func(string) error { return nil })
	editor.handleKey(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if editor.area.GetText() != "\r\nfirst\r\n" {
		t.Fatalf("CRLFのメモへ異なる改行を挿入しました: %q", editor.area.GetText())
	}
}

// TestNoteEditorTextValidationは不正UTF-8・非対応の制御文字・編集上限超過を拒否し、
// 対話画面へ安全に渡せる本文だけを許可することを検証する。
func TestNoteEditorTextValidation(t *testing.T) {
	for _, text := range []string{strings.Repeat("x", maxNoteEditBytes), strings.Repeat("\n", maxNoteEditLines-1), "日本語\t😀\r\n"} {
		if err := validateNoteEditText(text); err != nil {
			t.Fatal(err)
		}
	}

	for _, text := range []string{strings.Repeat("x", maxNoteEditBytes+1), strings.Repeat("\n", maxNoteEditLines), string([]byte{0xff}), "\x1b[31m"} {
		if err := validateNoteEditText(text); err == nil {
			t.Fatal("編集できない本文を受け付けました")
		}
	}
}

type noteEditFailureAfterCommit struct {
	*vault.Store
	calls int
}

// Putは実際の保存後に一度だけエラーを返し、コミット後の削除・同期失敗を再現する。
func (s *noteEditFailureAfterCommit) Put(name, kind string, in io.Reader, replace bool) error {
	if err := s.Store.Put(name, kind, in, replace); err != nil {
		return err
	}

	s.calls++
	if s.calls == 1 {
		return errors.New("保存済みですが後処理に失敗しました")
	}

	return nil
}

// TestNoteEditHandlesCommittedSaveErrorは保存が確定した後の失敗を再現し、元本文への再保存を省略せず、
// 不確かな保存結果を未保存と断定しないことを検証する。
func TestNoteEditHandlesCommittedSaveError(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "cancel"
		if retry {
			name = "retry_original"
		}
		t.Run(name, func(t *testing.T) {
			store := noteEditTestStore(t)
			if err := store.Put("memo", "note", strings.NewReader("original"), false); err != nil {
				t.Fatal(err)
			}
			injected := &noteEditFailureAfterCommit{Store: store}
			var message bytes.Buffer
			err := editNote(injected, "memo", true, &message, func(_, text string, save func(string) error) (bool, error) {
				if err := save("committed before error"); err == nil {
					t.Fatal("保存後エラーを再現できませんでした")
				}
				if retry {
					return true, save(text)
				}
				return false, nil
			})
			if err != nil {
				t.Fatal(err)
			}

			entry, err := store.Entry("memo")
			if err != nil {
				t.Fatal(err)
			}
			var actual bytes.Buffer
			if err := store.CopyTo(entry, &actual); err != nil {
				t.Fatal(err)
			}
			if retry {
				if injected.calls != 2 || actual.String() != "original" {
					t.Fatal("元の本文に戻す再保存が省略されました", actual.String())
				}
			} else if actual.String() != "committed before error" || !strings.Contains(message.String(), "getで現在の保存内容を確認") {
				t.Fatal("保存済みの可能性があるエラー後に、未保存と案内しました", message.String())
			}
		})
	}
}

// TestNoteCreationRejectsExistingNameBeforeOpeningEditorは置換指定なしの既存名を画面起動前に拒否し、
// 利用者の許可なく本文を変更しないことを確認する。
func TestNoteCreationRejectsExistingNameBeforeOpeningEditor(t *testing.T) {
	store := noteEditTestStore(t)
	if err := store.Put("memo", "note", strings.NewReader("original"), false); err != nil {
		t.Fatal(err)
	}

	opened := false
	err := editNote(store, "memo", false, &bytes.Buffer{}, func(string, string, func(string) error) (bool, error) {
		opened = true
		return false, nil
	})
	if err == nil || opened || !strings.Contains(err.Error(), "--replace") {
		t.Fatal("既存名で無断の編集を開始しました", err)
	}

	entry, err := store.Entry("memo")
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	if err := store.CopyTo(entry, &body); err != nil || body.String() != "original" {
		t.Fatal("既存の本文が変わりました", err)
	}
}

// TestNewNoteEditRetriesAfterCommittedErrorは新規登録がコミット後に失敗を返した場合も、
// 同じ排他セッション内で再保存でき、最後の本文が残ることを検証する。
func TestNewNoteEditRetriesAfterCommittedError(t *testing.T) {
	store := noteEditTestStore(t)
	injected := &noteEditFailureAfterCommit{Store: store}
	err := editNote(injected, "new", false, &bytes.Buffer{}, func(_, text string, save func(string) error) (bool, error) {
		if text != "" {
			t.Fatal("新規作成時に本文が空ではありません")
		}

		if err := save("first commit"); err == nil {
			t.Fatal("コミット後のエラーを再現できませんでした")
		}

		return true, save("retried body")
	})
	if err != nil || injected.calls != 2 {
		t.Fatal("新規作成のコミット後エラーから再保存できませんでした", err)
	}

	entry, err := store.Entry("new")
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	if err := store.CopyTo(entry, &body); err != nil || body.String() != "retried body" {
		t.Fatal("再保存した本文と一致しません", err)
	}
}
