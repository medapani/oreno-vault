package cli

import (
	"io"
	"slices"
	"strings"
	"testing"
)

// listOrderedNamesは短い試験用の登録名だけを抽出し、列の整形から独立して表示順を検証する。
func listOrderedNames(output string) []string {
	var names []string
	for index, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if index == 0 {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) > 0 {
			names = append(names, fields[0])
		}
	}

	return names
}

// TestListOrderingFlagsは既定・明示基準・両方の逆順・部分一致の組み合わせを、実際のCLI出力で確認する。
func TestListOrderingFlags(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	for _, name := range []string{"zeta", "Alpha", "alpha", "Beta"} {
		c.must(name, "note", name)
	}

	for _, test := range []struct {
		args []string
		want []string
	}{
		{[]string{"list"}, []string{"Alpha", "Beta", "alpha", "zeta"}},
		{[]string{"list", "--name"}, []string{"Alpha", "Beta", "alpha", "zeta"}},
		{[]string{"list", "--reverse"}, []string{"zeta", "alpha", "Beta", "Alpha"}},
		{[]string{"list", "--name", "--reverse"}, []string{"zeta", "alpha", "Beta", "Alpha"}},
		{[]string{"list", "--updated"}, []string{"Beta", "alpha", "Alpha", "zeta"}},
		{[]string{"list", "--updated", "--reverse"}, []string{"zeta", "Alpha", "alpha", "Beta"}},
		{[]string{"list", "--reverse", "ALP"}, []string{"alpha", "Alpha"}},
		{[]string{"list", "--updated", "alp"}, []string{"alpha", "Alpha"}},
	} {
		got := listOrderedNames(c.must("", test.args...))
		if !slices.Equal(got, test.want) {
			t.Fatalf("args=%v got=%v want=%v", test.args, got, test.want)
		}
	}

	c.must("changed", "note", "--replace", "zeta")
	if got := listOrderedNames(c.must("", "list", "--updated")); !slices.Equal(got, []string{"zeta", "Beta", "alpha", "Alpha"}) {
		t.Fatal("置換後のUPDATED順が更新されません", got)
	}
}

// TestListOrderingOptionErrorsは競合する基準・旧フラグ名・別コマンドへの誤指定を拒否することを確認する。
func TestListOrderingOptionErrors(t *testing.T) {
	for _, args := range [][]string{
		{"list", "--name", "--updated"},
		{"list", "--update"},
		{"note", "--reverse", "memo"},
		{"get", "--updated", "memo"},
	} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("不正な一覧オプションを許可しました: %v", args)
		}
	}
}
