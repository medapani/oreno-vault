package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"oreno-vault/internal/vault"
)

const (
	maxNoteEditBytes = int(vault.MiB)
	maxNoteEditLines = 10000
)

type noteEditorRunner func(name, text string, save func(string) error) (bool, error)

// noteEditStoreは編集に必要な操作を絞り、保存後のエラーを含む状態遷移も検証可能にする。
type noteEditStore interface {
	Entry(string) (vault.Entry, error)
	CopyTo(vault.Entry, io.Writer) error
	Put(string, string, io.Reader, bool) error
}

// editNoteは新規名または明示的な置換対象を編集し、既存メモは本文の最終認証が完了してから画面へ渡す。
// 平文の一時ファイルを作らず、保存後エラーの可能性を考慮して再保存と結果通知を行う。
// 呼び出し中はStoreの排他が保持される前提で、文字列コピーの完全消去は保証しない。
func editNote(s noteEditStore, name string, replace bool, out io.Writer, run noteEditorRunner) error {
	entry, err := s.Entry(name)
	exists := err == nil
	if err != nil && !errors.Is(err, vault.ErrEntryNotFound) {
		return err
	}
	defer clear(entry.Key)

	if exists && !replace {
		return errors.New("同名の登録があります。編集する場合は--replaceを指定してください")
	}

	var body bytes.Buffer
	if exists {
		if entry.Kind != "note" {
			return errors.New("対話編集できるのはメモだけです。ファイル・ディレクトリはadd --replaceで更新してください")
		}

		if entry.Size > int64(maxNoteEditBytes) {
			return noteEditLimitError()
		}

		// 終端の認証まで完了してから画面を開き、未検証の本文を編集・保存させない。
		if err := s.CopyTo(entry, &body); err != nil {
			clear(body.Bytes())
			return err
		}
	}
	defer clear(body.Bytes())

	original := body.String()
	if err := validateNoteEditText(original); err != nil {
		return err
	}

	changed := false
	saveAttempted := false
	saveFailed := false
	saved, err := run(name, original, func(text string) error {
		if err := validateNoteEditText(text); err != nil {
			return err
		}

		if exists && !saveAttempted && text == original {
			return nil
		}

		// 保存済みのエラーもあるため、最初の保存を試した後は元本文との一致で省略しない。
		// ロック保持中の同じセッションでは、初回の作成がコミット後エラーでも再保存を許可する。
		effectiveReplace := replace || saveAttempted
		saveAttempted = true
		if err := s.Put(name, "note", strings.NewReader(text), effectiveReplace); err != nil {
			saveFailed = true
			return err
		}

		saveFailed = false
		changed = true
		return nil
	})
	if err != nil {
		if changed {
			return fmt.Errorf("メモは保存済みですが、編集画面の終了処理に失敗しました: %w", err)
		}

		if saveAttempted {
			return fmt.Errorf("保存操作後に編集画面でエラーが発生しました。getで現在の保存内容を確認してください: %w", err)
		}

		return err
	}

	message := "編集を中止しました。"
	if saveFailed {
		message = "編集を終了しました。保存処理でエラーが発生したため、getで現在の保存内容を確認してください。"
	}
	if saved {
		message = "変更はありません。"
		if changed {
			message = "メモを保存しました。"
		}
	}

	_, err = fmt.Fprintln(out, message)
	return err
}

// noteEditLimitErrorは対話編集の容量・行数上限と、大きな本文をファイル経由で編集する方法を案内するエラーを返す。
func noteEditLimitError() error {
	return errors.New("対話編集は本文1MiB・10000行までです。大きなメモはget --outputで取り出して編集し、note --replace 名前 < ファイルで更新してください")
}

// validateNoteEditTextは対話編集固有の1MiB・10000行制限とUTF-8を確認し、改行・復帰・タブ以外の制御文字を拒否する。
// Vaultの保存容量制限とは別の画面用検証で、本文全般からあらゆる不可視文字を排除するものではない。
func validateNoteEditText(text string) error {
	if len(text) > maxNoteEditBytes || strings.Count(text, "\n")+1 > maxNoteEditLines {
		return noteEditLimitError()
	}

	if !utf8.ValidString(text) {
		return errors.New("メモ本文はUTF-8で入力してください")
	}

	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return errors.New("対話編集に対応しない制御文字を含んでいます。get --outputで取り出して編集し、ファイルから更新してください")
		}
	}

	return nil
}
