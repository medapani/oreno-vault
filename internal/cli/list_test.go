package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rivo/uniseg"

	"oreno-vault/internal/vault"
)

// TestListNameWrappingPreservesGraphemesは長い名前の折り返しで文字を欠落させず、
// 結合文字や絵文字を途中分割せずNAME列内へ収めることを検証する。
func TestListNameWrappingPreservesGraphemes(t *testing.T) {
	for _, name := range []string{
		"short-name",
		"日本語とASCIIの混在した名前",
		strings.Repeat("x", 32),
		strings.Repeat("x", 33),
		strings.Repeat("長い登録名", 12),
		strings.Repeat("x", 31) + "日本語",
		strings.Repeat("x", 31) + "e\u0301" + "suffix",
		strings.Repeat("🇯🇵", 17),
		strings.Repeat("👍🏽", 17),
		"e" + strings.Repeat("\u0301", 80) + strings.Repeat("x", 39),
		"  " + strings.Repeat("name ", 30) + "  ",
	} {
		t.Run(name, func(t *testing.T) {
			lines := wrapListName(name)
			if strings.Join(lines, "") != name {
				t.Fatal("折り返しによって登録名が欠落・変更されました", lines)
			}

			for _, line := range lines {
				if line == "" || !utf8.ValidString(line) || uniseg.StringWidth(line) > 32 {
					t.Fatalf("空行・文字の分断・NAME列のはみ出しがあります: %q", line)
				}
			}

			// 折り返した行の境界が、元の文字列のgrapheme境界と一致することを検証する。
			boundaries := map[int]bool{0: true}
			clusters := uniseg.NewGraphemes(name)
			for clusters.Next() {
				_, end := clusters.Positions()
				boundaries[end] = true
			}

			offset := 0
			for _, line := range lines {
				offset += len(line)
				if !boundaries[offset] {
					t.Fatal("結合文字や絵文字の途中で分割しました")
				}
			}
		})
	}
}

// TestListColumnsAlignForUnicodeAndLongNamesは日本語・長い名前でも属性列の表示位置がそろい、
// 継続行へ属性がはみ出さずSIZEが右揃えになることを確認する。
func TestListColumnsAlignForUnicodeAndLongNames(t *testing.T) {
	updated := time.Date(2026, 12, 8, 1, 2, 3, 0, time.UTC)
	for _, name := range []string{"note", "日本語", "cafe\u0301", "👍🏽資料", strings.Repeat("long-name", 12), strings.Repeat("長い名前", 10)} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			entry := vault.Entry{Name: name, Kind: "note", Size: 1536, Updated: updated}
			if err := writeListEntry(&out, entry); err != nil {
				t.Fatal(err)
			}

			lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
			first := lines[0]
			typeIndex := strings.Index(first, "  note  ")
			updatedIndex := strings.Index(first, "2026-12-08T01:02:03Z")
			if typeIndex < 0 || updatedIndex < 0 || uniseg.StringWidth(first[:typeIndex+2]) != 34 || uniseg.StringWidth(first[:updatedIndex]) != 49 {
				t.Fatalf("後続列の位置が揃っていません: %q", first)
			}

			if strings.Contains(first, "\t") || !strings.Contains(first, "   1.5K  ") {
				t.Fatalf("タブが残っているか、SIZE列の右揃えが不正です: %q", first)
			}

			for _, line := range lines[1:] {
				if uniseg.StringWidth(line) > 32 || strings.Contains(line, "2026-") {
					t.Fatal("継続行でNAME列以外へ出力しました", line)
				}
			}
		})
	}
}

// TestListOverwideGraphemeKeepsMetadataAlignedは1つの文字のまとまりがNAME列より広くても、
// 名前を壊さず別行にして属性列を維持することを検証する。
func TestListOverwideGraphemeKeepsMetadataAligned(t *testing.T) {
	name := "a" + strings.Repeat("\u093e", 40)
	if err := vault.ValidateName(name); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	entry := vault.Entry{Name: name, Kind: "file", Size: 1, Updated: time.Date(2026, 12, 8, 1, 2, 3, 0, time.UTC)}
	if err := writeListEntry(&out, entry); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 || lines[0] != name {
		t.Fatal("列幅を超える文字のまとまりが欠落・分断されました", out.String())
	}

	typeIndex := strings.Index(lines[1], "file")
	updatedIndex := strings.Index(lines[1], "2026-12-08T01:02:03Z")
	if typeIndex != 34 || updatedIndex != 49 {
		t.Fatal("大きな文字のまとまりにより属性列がずれました", out.String())
	}
}

// TestListNameFilterは空検索・部分一致・Unicodeの大小文字・正規表現記号を含む検索を検証し、
// 名前全体の表示とリテラル検索を維持することを確認する。
func TestListNameFilter(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	names := []string{"xxx", "before-xxx-after", "XXX", "日記-仕事", "project notes", "literal*name", strings.Repeat("a", 31) + "needle", "--dash", "符号Σ", "符号S"}

	for _, name := range names {
		c.must("test", "note", "--", name)
	}

	all := c.must("", "list")
	blocks := listTestEntryBlocks(t, c)
	for _, tc := range []struct {
		query   string
		matches []string
	}{
		{query: "xxx", matches: []string{names[0], names[1], names[2]}},
		{query: "XXX", matches: []string{names[0], names[1], names[2]}},
		{query: "xXx", matches: []string{names[0], names[1], names[2]}},
		{query: "PROJECT NOTES", matches: []string{names[4]}},
		{query: "仕事", matches: []string{names[3]}},
		{query: "project notes", matches: []string{names[4]}},
		{query: "*", matches: []string{names[5]}},
		{query: "aneedle", matches: []string{names[6]}},
		{query: "--dash", matches: []string{names[7]}},
		{query: "符号ς", matches: []string{names[8]}},
		{query: "符号ſ", matches: []string{names[9]}},
		{query: "missing", matches: nil},
		{query: strings.Repeat("x", 201), matches: nil},
		{query: "", matches: names},
	} {
		t.Run(tc.query, func(t *testing.T) {
			args := []string{"list", tc.query}
			if strings.HasPrefix(tc.query, "-") {
				args = []string{"list", "--", tc.query}
			}

			got := c.must("", args...)
			if !strings.HasPrefix(got, "NAME") {
				t.Fatal("一覧の見出しがありません", got)
			}

			if tc.query == "" && got != all {
				t.Fatal("空文字の検索で一覧が変わりました")
			}

			// 一致した登録の継続行も含めて取り除き、非一致の登録や余分な出力が残らないことを確認する。
			remaining := strings.SplitN(got, "\n", 2)[1]
			for _, name := range tc.matches {
				block := blocks[name]
				if !strings.Contains(remaining, block) {
					t.Fatalf("一致する登録の完全な表示がありません: %q\n%s", name, got)
				}

				remaining = strings.Replace(remaining, block, "", 1)
			}

			if remaining != "" {
				t.Fatalf("検索に一致しない登録が含まれています: %q\n%s", tc.query, remaining)
			}
		})
	}
}

// listTestEntryBlocksは登録ごとの完全な表示を取得し、フィルター結果を折り返し込みで比較できるようにする。
func listTestEntryBlocks(t *testing.T, c *testCLI) map[string]string {
	t.Helper()
	key, err := loadKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	store, err := vault.Open(c.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.Unlock([]byte("abcdef"), key); err != nil {
		t.Fatal(err)
	}

	blocks := make(map[string]string)
	if err := store.ForEach(func(entry vault.Entry) error {
		var out bytes.Buffer
		if err := writeListEntry(&out, entry); err != nil {
			return err
		}

		blocks[entry.Name] = out.String()
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	return blocks
}
