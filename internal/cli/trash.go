package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"oreno-vault/internal/vault"
)

// executeTrashは通常の一覧と同じ表示と、復元・完全削除を提供する。
func executeTrash(s *vault.Store, cmd command, password, key []byte, out io.Writer) error {
	switch cmd.trashAction {
	case "list":
		filter := ""
		if len(cmd.args) > 0 {
			filter = cmd.args[0]
		}

		return listTrash(s, out, filter)
	case "restore":
		if err := s.RestoreTrash(cmd.args[0]); err != nil {
			return err
		}

		_, err := fmt.Fprintf(out, "%qを復元しました。\n", cmd.args[0])
		return err
	case "empty":
		// 確認前に全索引を検証する。本文や一覧全体をメモリに載せない。
		count := 0
		if err := s.ForEachTrash(func(vault.TrashRecord) error {
			count++
			return nil
		}); err != nil {
			return err
		}

		if count > 0 && !cmd.yes {
			if err := confirmEmptyTrash(count); err != nil {
				return err
			}
		}

		// 0件でも再構築を行い、削除後・再構築前の失敗から再実行できるようにする。
		if err := s.EmptyTrash(password, key); err != nil {
			return err
		}

		message := "ゴミ箱を空にし、索引を再構築しました。"
		if count == 0 {
			message = "ゴミ箱は空です。索引を再構築しました。"
		}

		_, err := fmt.Fprintln(out, message)
		return err
	}

	return errors.New("不明なゴミ箱操作です")
}

// confirmEmptyTrashは標準入力と別の端末でゴミ箱全件の完全削除を警告し、小文字yesの入力を求める。端末がなければ中止し、
// 自動実行で確認を省くには明示的な--yesを必要とする。
func confirmEmptyTrash(count int) error {
	tty, err := openTerminal()
	if err != nil {
		return errors.New("完全削除の確認用端末を開けません。自動実行ではtrash empty --yesを指定してください")
	}
	defer tty.Close()

	return readEmptyTrashConfirmation(tty, tty, count)
}

// readEmptyTrashConfirmationは削除対象の件数と復元不能の警告を出し、改行まで入力した小文字yesだけを承認する。
// CRLFは許可し、EOF・空入力・余分な空白・大小文字違いは中止として扱う。
func readEmptyTrashConfirmation(in io.Reader, out io.Writer, count int) error {
	if _, err := fmt.Fprintf(out, "警告: ゴミ箱の全%d件を完全削除します。復元できません。続行するにはyesと入力してください: ", count); err != nil {
		return err
	}

	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil || strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") != "yes" {
		return errors.New("ゴミ箱の完全削除を中止しました")
	}

	return nil
}
