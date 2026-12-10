package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRenameCLIはメモの名前変更・再取得・一覧検索・使用量不変・上書き拒否をCLIから検証する。
func TestRenameCLI(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("memo body", "note", "old")
	c.must("target body", "note", "target")
	before := c.must("", "usage")
	out := c.must("", "rename", "old", "新しい名前")
	if !strings.Contains(out, "名前を変更しました") || c.must("", "get", "新しい名前") != "memo body" {
		t.Fatal("名前変更が反映されません", out)
	}
	if _, err := c.run("", "get", "old"); err == nil {
		t.Fatal("旧名で取得できました")
	}
	if listing := c.must("", "list", "新しい"); !strings.Contains(listing, "新しい名前") {
		t.Fatal("新名で一覧を絞り込めません", listing)
	}
	if c.must("", "usage") != before {
		t.Fatal("名前変更で使用量が変わりました")
	}

	if _, err := c.run("", "rename", "新しい名前", "target"); err == nil {
		t.Fatal("変更先を上書きしました")
	}
	if c.must("", "get", "target") != "target body" || c.must("", "get", "新しい名前") != "memo body" {
		t.Fatal("拒否した名前変更でデータが変わりました")
	}
	if out := c.must("", "rename", "新しい名前", "新しい名前"); !strings.Contains(out, "変更はありません") {
		t.Fatal("同じ名前の指定を区別しません", out)
	}
}

// TestRenameFileAndDirectoryCLIは暗号化本文を変更せず、登録ファイルとディレクトリを新名から取り出せることを検証する。
func TestRenameFileAndDirectoryCLI(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	file := filepath.Join(c.parent, "source.bin")
	body := []byte{0, 1, 2, 0xff}
	if err := os.WriteFile(file, body, 0600); err != nil {
		t.Fatal(err)
	}
	c.must("", "add", "attachment", file)
	c.must("", "rename", "attachment", "new attachment")
	output := filepath.Join(c.parent, "output.bin")
	c.must("", "get", "--output", output, "new attachment")
	if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, body) {
		t.Fatal("ファイルを新名で取得できません", err)
	}

	directory := filepath.Join(c.parent, "project")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "memo.txt"), []byte("directory body"), 0600); err != nil {
		t.Fatal(err)
	}
	c.must("", "add", "project", directory)
	oldTar := filepath.Join(c.parent, "old.tar")
	c.must("", "get", "--output", oldTar, "project")
	c.must("", "rename", "project", "new-project")
	newTar := filepath.Join(c.parent, "new.tar")
	c.must("", "get", "--output", newTar, "new-project")
	before, err := os.ReadFile(oldTar)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(newTar)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("名前変更でtar本文が変わりました", err)
	}

	extracted := filepath.Join(c.parent, "extracted")
	c.must("", "get", "--output", extracted, "new-project")
	if got, err := os.ReadFile(filepath.Join(extracted, "memo.txt")); err != nil || string(got) != "directory body" {
		t.Fatal("ディレクトリを新名で展開できません", err)
	}
}

// TestRenameCLIRequiresAuthenticationは誤ったパスワードでは変更しないことを確認する。
// 正しい認証後に旧名で本文を取得し、拒否した操作が元の登録を壊さないことも検証する。
func TestRenameCLIRequiresAuthentication(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("body", "note", "old")
	if err := os.WriteFile(c.password, []byte("wrong-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := c.run("", "rename", "old", "new"); err == nil || out != "" {
		t.Fatal("認証失敗で名前変更を受け付けました", err)
	}
	if err := os.WriteFile(c.password, []byte("abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := c.must("", "get", "old"); got != "body" {
		t.Fatal("認証失敗で元の登録が変わりました")
	}
}

// TestRenameOptionsは旧名・新名の2引数を受理し、個数・不正名・用途外フラグを認証処理の前に拒否する。
func TestRenameOptions(t *testing.T) {
	for _, args := range [][]string{{"rename", "old", "new"}, {"rename", "--", "-old", "-new"}} {
		if _, cmd, err := parse(args, io.Discard); err != nil || cmd.name != "rename" {
			t.Fatal("名前変更を解析できません", args, err)
		}
	}
	for _, args := range [][]string{
		{"rename"}, {"rename", "old"}, {"rename", "old", "new", "extra"}, {"rename", "old", ""},
		{"rename", "old", "bad\nname"}, {"rename", "old", strings.Repeat("x", 201)},
		{"rename", "--replace", "old", "new"}, {"rename", "--yes", "old", "new"},
	} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatal("不正な名前変更を受理しました", args)
		}
	}
}
