package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"oreno-vault/internal/vault"
)

// usageStoreは使用量の集計に必要な索引走査と設定だけを提供し、本文ファイルへのアクセスを必要としない。
// 呼び出し中は認証済みStoreの排他を保持し、登録・削除・設定変更を並行実行しない。
type usageStore interface {
	Settings() vault.Settings
	ForEach(func(vault.Entry) error) error
	ForEachTrash(func(vault.TrashRecord) error) error
}

type usageAmount struct {
	files int
	used  int64
}

// usageSummaryは全体・3種類・ゴミ箱の集計値だけを保持し、全登録や本文鍵をためない。
type usageSummary struct {
	settings vault.Settings
	total    usageAmount
	byType   [3]usageAmount
	trash    usageAmount
}

// usageは全件の認証と件数・容量の照合に成功してから、全体とTYPE別の使用量を出力する。
// 容量は登録本文のサイズで、ゴミ箱を含む。TYPE別の残量は独立した枠ではなく共通の空き容量を表示する。
func usage(s usageStore, out io.Writer) error {
	summary, err := collectUsage(s)
	if err != nil {
		return err
	}

	var buffer bytes.Buffer
	if err := writeUsage(&buffer, summary); err != nil {
		return err
	}

	_, err = buffer.WriteTo(out)
	return err
}

// collectUsageは索引を1件ずつ認証復号する既存走査を使い、本文を読まずに固定数のカウンターへ集計する。
// ゴミ箱の削除中データも容量解放が確定するまで含め、走査失敗時は集計途中の値を返さない。
func collectUsage(s usageStore) (usageSummary, error) {
	summary := usageSummary{settings: s.Settings()}
	if err := summary.settings.Validate(); err != nil {
		return usageSummary{}, err
	}

	if err := s.ForEach(func(entry vault.Entry) error { return summary.add(entry, false) }); err != nil {
		return usageSummary{}, err
	}

	if err := s.ForEachTrash(func(record vault.TrashRecord) error { return summary.add(record.Entry, true) }); err != nil {
		return usageSummary{}, err
	}

	if summary.total.files > summary.settings.MaxEntries || summary.total.used > summary.settings.MaxTotalSize {
		return usageSummary{}, errors.New("登録データの件数・容量が設定上限を超えています")
	}

	return summary, nil
}

// addは登録種類を固定の3区分へ対応させ、全体とゴミ箱の合計も更新する。名前や本文鍵は保持しない。
func (s *usageSummary) add(entry vault.Entry, trash bool) error {
	index := 0
	switch entry.Kind {
	case "note":
	case "file":
		index = 1
	case "directory":
		index = 2
	default:
		return errors.New("登録データの種類が不正です")
	}

	if entry.Size < 0 || entry.Size > s.settings.MaxItemSize {
		return errors.New("登録データの容量が不正です")
	}

	s.total.files++
	s.total.used += entry.Size
	s.byType[index].files++
	s.byType[index].used += entry.Size
	if trash {
		s.trash.files++
		s.trash.used += entry.Size
	}

	return nil
}

// writeUsageは認証済み集計値を固定順で出力し、空のTYPEも表示する。
// 各TYPEに個別の容量制限はないため、FREEは共通残量、USE%は全体上限に対する割合で統一する。
func writeUsage(out io.Writer, summary usageSummary) error {
	if _, err := fmt.Fprintf(out, "%-5s  %8s  %7s  %7s  %7s\n", "TYPE", "FILES", "USED", "FREE", "USE%"); err != nil {
		return err
	}

	free := summary.settings.MaxTotalSize - summary.total.used
	if err := writeUsageRow(out, "ALL", summary.total, summary.settings.MaxTotalSize, free); err != nil {
		return err
	}

	for index, kind := range []string{"note", "file", "dir"} {
		if err := writeUsageRow(out, kind, summary.byType[index], summary.settings.MaxTotalSize, free); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(out, "\n上限: %s / ゴミ箱: %d件 %s（集計に含む）\n", formatSize(summary.settings.MaxTotalSize), summary.trash.files, formatSize(summary.trash.used)); err != nil {
		return err
	}

	_, err := fmt.Fprintln(out, "FREEは全TYPE共通、USE%は全体上限に対する割合です。\nFILESは登録件数です（ディレクトリは1登録を1件として集計）。")
	return err
}

// writeUsageRowは容量をB・K・M・G・T、使用率を小数2桁で表示し、数値列を右揃えにする。
func writeUsageRow(out io.Writer, kind string, amount usageAmount, limit, free int64) error {
	percent := 100 * float64(amount.used) / float64(limit)
	_, err := fmt.Fprintf(out, "%-5s  %8d  %7s  %7s  %6.2f%%\n", kind, amount.files, formatSize(amount.used), formatSize(free), percent)
	return err
}
