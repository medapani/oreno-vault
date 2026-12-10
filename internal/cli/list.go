package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/rivo/uniseg"

	"oreno-vault/internal/vault"
)

const listNameWidth = 32

// listOptionsは一覧の基準と走査方向を保持する。基準未指定時はNAME昇順として扱う。
type listOptions struct {
	name    bool
	updated bool
	reverse bool
}

// listは通常データの索引を逐次走査し、共通の一覧整形と名前フィルターで表示する。
func list(s *vault.Store, out io.Writer, filter string, options listOptions) error {
	order := vault.ListByName
	if options.updated {
		order = vault.ListByUpdated
	}

	return writeEntryList(out, filter, func(visit func(vault.Entry) error) error {
		return s.ForEachOrdered(order, options.reverse, visit)
	})
}

// listTrashは削除日時をUPDATED列に表示し、通常一覧と同じ整形・検索を使う。
func listTrash(s *vault.Store, out io.Writer, filter string) error {
	return writeEntryList(out, filter, func(visit func(vault.Entry) error) error {
		return s.ForEachTrash(func(record vault.TrashRecord) error {
			entry := record.Entry
			entry.Updated = record.DeletedAt
			return visit(entry)
		})
	})
}

// writeEntryListは検索語を正規表現のリテラルとして扱い、Unicodeの大小文字を区別せず部分一致で絞り込む。
// 表示しない項目も索引検証を続け、一覧全体をためずバッファ出力する。
func writeEntryList(out io.Writer, filter string, walk func(func(vault.Entry) error) error) error {
	// 検索語はリテラルのまま扱い、Unicodeの大小文字の対応は標準ライブラリに任せる。
	matcher, err := regexp.Compile("(?i)" + regexp.QuoteMeta(filter))
	if err != nil {
		return errors.New("一覧の検索文字列を処理できません")
	}

	// 全一覧を保持せず、表示する1件の名前だけを折り返して順次出力する。
	buffer := bufio.NewWriterSize(out, 64*1024)
	if err := writeListRow(buffer, "NAME", "TYPE", "SIZE", "UPDATED"); err != nil {
		return err
	}

	err = walk(func(entry vault.Entry) error {
		// 表示上の折り返しではなく元の名前を検索し、一致しない項目も索引の検証は続ける。
		if filter != "" && !matcher.MatchString(entry.Name) {
			return nil
		}

		return writeListEntry(buffer, entry)
	})

	return errors.Join(err, buffer.Flush())
}

// writeListEntryは最初の行だけに属性を表示し、長い登録名はNAME列の中で全文を表示する。
func writeListEntry(out io.Writer, entry vault.Entry) error {
	kind := entry.Kind
	if kind == "directory" {
		kind = "dir"
	}

	lines := wrapListName(entry.Name)

	// 単一のgraphemeが列幅を超える場合も、文字を壊したり後続列を押し出したりしない。
	for _, line := range lines {
		if uniseg.StringWidth(line) <= listNameWidth {
			continue
		}

		if _, err := fmt.Fprintln(out, entry.Name); err != nil {
			return err
		}

		lines = []string{""}
		break
	}

	if err := writeListRow(out, lines[0], kind, formatSize(entry.Size), entry.Updated.Format(time.RFC3339)); err != nil {
		return err
	}

	for _, line := range lines[1:] {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}

	return nil
}

// writeListRowはバイト数やタブ位置ではなく、端末上の表示幅で後続列を揃える。
func writeListRow(out io.Writer, name, kind, size, updated string) error {
	padding := strings.Repeat(" ", max(0, listNameWidth-uniseg.StringWidth(name)))
	_, err := fmt.Fprintf(out, "%s%s  %-4s  %7s  %s\n", name, padding, kind, size, updated)

	return err
}

// wrapListNameは結合文字や絵文字の途中で切らず、1件分だけを表示幅32桁を目安に分割する。
func wrapListName(name string) []string {
	graphemes := uniseg.NewGraphemes(name)
	start, width := 0, 0
	var lines []string

	for graphemes.Next() {
		current, _ := graphemes.Positions()
		if width+graphemes.Width() > listNameWidth && current > start {
			lines = append(lines, name[start:current])
			start, width = current, 0
		}

		width += graphemes.Width()
	}

	return append(lines, name[start:])
}

// formatSizeはバイト数を1024倍ごとのB・K・M・G・Tへ換算し、K以上は小数1桁で表示する。
// 丸めで1024になる境界も次の単位へ進め、保存制限の判定には使わない。
func formatSize(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%dB", size)
	}

	value := float64(size)
	units := "BKMGT"
	unit := 0

	// 1024倍で単位を進め、丸めで1024になる場合も次の単位に揃える。
	for unit < len(units)-1 && math.Round(value*10)/10 >= 1024 {
		value /= 1024
		unit++
	}

	return fmt.Sprintf("%.1f%c", value, units[unit])
}
