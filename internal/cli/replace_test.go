package cli

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestReplaceFlagAfterCommandはreplaceをコマンド直後でのみ受理し、
// 値の指定を反映して用途外のコマンドでは拒否することを検証する。
func TestReplaceFlagAfterCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		replace bool
	}{
		{name: "local_note", args: []string{"note", "--replace", "memo"}, replace: true},
		{name: "local_add", args: []string{"add", "--replace", "attachment", "input.txt"}, replace: true},
		{name: "short_spelling", args: []string{"note", "-replace", "memo"}, replace: true},
		{name: "local_false", args: []string{"note", "--replace=false", "memo"}},
		{name: "not_specified", args: []string{"note", "memo"}},
		{name: "literal_name", args: []string{"note", "--", "--replace"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cmd, err := parse(tc.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}

			if cmd.replace != tc.replace {
				t.Fatalf("--replaceの設定が反映されません: %+v", cmd)
			}
		})
	}

	for _, args := range [][]string{
		{"--replace"},
		{"--replace", "note", "memo"},
		{"--replace", "add", "attachment", "input.txt"},
		{"-replace", "note", "memo"},
		{"--replace=false", "note", "memo"},
		{"note", "--replace=invalid", "memo"},
		{"--replace", "list"},
		{"--replace=false", "list"},
		{"--replace", "get", "memo"},
		{"--replace", "init"},
		{"--replace", "--balse"},
		{"--replace=invalid", "note", "memo"},
	} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatal("不正な--replace指定を許可しました", args)
		}
	}
}

// TestLocalReplaceUpdatesExistingEntriesはコマンド直後のreplaceでメモとファイルを置換でき、
// 明示しない場合は既存データを保持して拒否することを確認する。
func TestLocalReplaceUpdatesExistingEntries(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("original", "note", "memo")
	c.must("updated", "note", "--replace", "memo")
	if got := c.must("", "get", "memo"); got != "updated" {
		t.Fatal("コマンド直後の--replaceで置き換えられませんでした", got)
	}

	for _, args := range [][]string{{"note", "memo"}, {"note", "--replace=false", "memo"}} {
		if _, err := c.run("must not overwrite", args...); err == nil {
			t.Fatal("明示した置換の許可なしに既存データを変更しました", args)
		}
	}

	if got := c.must("", "get", "memo"); got != "updated" {
		t.Fatal("拒否した置き換えで既存データが変わりました", got)
	}

	source := filepath.Join(c.parent, "source.txt")
	if err := os.WriteFile(source, []byte("file content"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "add", "--replace", "memo", source)
	destination := filepath.Join(c.parent, "output.txt")
	c.must("", "get", "--output", destination, "memo")
	content, err := os.ReadFile(destination)
	if err != nil || string(content) != "file content" {
		t.Fatal("addで置き換えたデータが一致しません", err)
	}
}
