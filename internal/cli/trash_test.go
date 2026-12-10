package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTrashCommandsは通常一覧との分離、検索・復元・完全削除をCLIから確認する。
func TestTrashCommands(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	name := "長い名前ABCDEFGHIJKLMNOPQRSTUVWXYZ日記Memo"
	c.must("本文", "note", name)
	active := c.must("", "list")
	if !strings.Contains(c.must("", "rm", name), "ゴミ箱へ移動") {
		t.Fatal("移動結果が表示されません")
	}

	if got := c.must("", "list"); len(strings.Split(strings.TrimSpace(got), "\n")) != 1 {
		t.Fatal("通常一覧に残っています", got)
	}

	listing := c.must("", "trash")
	activeLines := strings.Split(strings.TrimSpace(active), "\n")
	trashLines := strings.Split(strings.TrimSpace(listing), "\n")
	if len(activeLines) != len(trashLines) || activeLines[0] != trashLines[0] {
		t.Fatal("通常一覧とゴミ箱のUIが異なります", active, listing)
	}

	if got := c.must("", "trash", "list", "mEmO"); got != listing {
		t.Fatal("大文字・小文字を区別して検索しました", got)
	}

	if got := c.must("", "trash", "list", "[absent]"); len(strings.Split(strings.TrimSpace(got), "\n")) != 1 {
		t.Fatal("部分一致フィルターが動きません", got)
	}

	c.must("", "trash", "restore", name)
	if got := c.must("", "get", name); got != "本文" {
		t.Fatal("内容が戻りません", got)
	}

	c.must("", "rm", "--yes", name)
	c.must("", "trash", "empty", "--yes")
	if _, err := c.run("", "trash", "restore", name); err == nil {
		t.Fatal("完全削除したデータを復元しました")
	}

	if got := c.must("", "trash", "empty"); !strings.Contains(got, "空です") {
		t.Fatal("空の状態を表示しません", got)
	}
}

// TestTrashDirectoryRestoreはディレクトリもtar本文を変更せずゴミ箱から戻せることを確認する。
func TestTrashDirectoryRestore(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	source := filepath.Join(c.parent, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(source, "memo.txt"), []byte("directory"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "add", "project", source)
	c.must("", "rm", "project")
	c.must("", "trash", "restore", "project")
	output := filepath.Join(c.parent, "output")
	c.must("", "get", "--output", output, "project")
	got, err := os.ReadFile(filepath.Join(output, "memo.txt"))
	if err != nil || string(got) != "directory" {
		t.Fatal("ディレクトリが戻りません", string(got), err)
	}
}

// TestEmptyTrashConfirmationは警告の表示と、yesの完全一致による確認を検証する。
func TestEmptyTrashConfirmation(t *testing.T) {
	for _, answer := range []string{"yes\n", "yes\r\n", "", "\n", "yes", "y\n", "YES\n", " yes\n", "yes \n"} {
		var warning bytes.Buffer
		err := readEmptyTrashConfirmation(strings.NewReader(answer), &warning, 12)
		if (err == nil) != (answer == "yes\n" || answer == "yes\r\n") {
			t.Fatalf("確認入力%qの扱いが異なります: %v", answer, err)
		}

		for _, required := range []string{"警告", "12件", "完全削除", "復元できません", "yes"} {
			if !strings.Contains(warning.String(), required) {
				t.Fatalf("警告に%sがありません: %s", required, warning.String())
			}
		}
	}
}

// TestTrashOptionsはゴミ箱の一覧・復元・全消去の有効な指定を受理し、
// 不明な操作・過剰引数・用途外フラグを拒否することを確認する。
func TestTrashOptions(t *testing.T) {
	for _, args := range [][]string{
		{"trash"}, {"trash", "list"}, {"trash", "list", "Memo"},
		{"trash", "restore", "memo"}, {"trash", "restore", "--", "--name"},
		{"trash", "empty"}, {"trash", "empty", "--yes"},
	} {
		if _, _, err := parse(args, io.Discard); err != nil {
			t.Fatalf("有効な指定を拒否しました: %v, %v", args, err)
		}
	}

	for _, args := range [][]string{
		{"trash", "unknown"}, {"trash", "list", "a", "b"}, {"trash", "restore"},
		{"trash", "empty", "memo"}, {"trash", "list", "--yes"}, {"--replace", "trash"},
	} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("無効な指定を許可しました: %v", args)
		}
	}
}

// TestTrashEmptyRebuildsDatabaseは全削除時と0件の再実行時にDBが置換され、通常データを維持することをCLIから検証する。
func TestTrashEmptyRebuildsDatabase(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("retained", "note", "keep")
	c.must("removed", "note", "remove")
	c.must("", "rm", "remove")
	path := filepath.Join(c.dir, "ovault.enc")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	out := c.must("", "trash", "empty", "--yes")
	after, err := os.Stat(path)
	if err != nil || os.SameFile(before, after) || !strings.Contains(out, "索引を再構築") {
		t.Fatal("ゴミ箱の全削除後に索引を再構築しません", out, err)
	}

	// 0件なら削除確認の端末を必要とせず、前回の再構築失敗を再試行できる。
	out = c.must("", "trash", "empty")
	retried, err := os.Stat(path)
	if err != nil || os.SameFile(after, retried) || !strings.Contains(out, "空です") || !strings.Contains(out, "索引を再構築") {
		t.Fatal("空のゴミ箱で索引の再構築を省略しました", out, err)
	}

	if got := c.must("", "get", "keep"); got != "retained" {
		t.Fatal("再構築で通常データを変更しました", got)
	}

	if _, err := c.run("", "get", "remove"); err == nil {
		t.Fatal("完全削除したデータを取得できました")
	}
}
