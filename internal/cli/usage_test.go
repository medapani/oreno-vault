package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"oreno-vault/internal/vault"
)

// usageTestStoreは索引だけを提供し、走査途中での検証エラーも再現する。本文へアクセスする機能は持たない。
type usageTestStore struct {
	settings  vault.Settings
	active    []vault.Entry
	trash     []vault.TrashRecord
	activeErr error
	trashErr  error
}

// Settingsは試験用の容量・件数上限を返す。
func (s usageTestStore) Settings() vault.Settings { return s.settings }

// ForEachは通常データを逐次渡し、全件照合時に相当するエラーを最後に返す。
func (s usageTestStore) ForEach(visit func(vault.Entry) error) error {
	for _, entry := range s.active {
		if err := visit(entry); err != nil {
			return err
		}
	}

	return s.activeErr
}

// ForEachTrashは削除中のものも含む試験用ゴミ箱を逐次渡す。
func (s usageTestStore) ForEachTrash(visit func(vault.TrashRecord) error) error {
	for _, record := range s.trash {
		if err := visit(record); err != nil {
			return err
		}
	}

	return s.trashErr
}

// usageTestSettingsは独立したTYPE枠を設けず、合計1MiBの試験用上限を作る。
func usageTestSettings() vault.Settings {
	settings := vault.DefaultSettings()
	settings.MaxTotalSize, settings.MaxItemSize = vault.MiB, vault.MiB
	return settings
}

// usageTestRowsは固定4行の表を分解し、注記の数値を誤って集計行として扱わないようにする。
func usageTestRows(t *testing.T, output string) [][]string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 5 || !reflect.DeepEqual(strings.Fields(lines[0]), []string{"TYPE", "FILES", "USED", "FREE", "USE%"}) {
		t.Fatal("使用量の表見出しが不正です", output)
	}

	rows := make([][]string, 0, 4)
	for _, line := range lines[1:5] {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			t.Fatal("使用量の列数が不正です", line)
		}

		rows = append(rows, fields)
	}

	return rows
}

// TestUsageTotalsAndTypesはゴミ箱を含むTYPE合計と、全TYPE共通の残量・全体上限基準の使用率を検証する。
func TestUsageTotalsAndTypes(t *testing.T) {
	s := usageTestStore{
		settings: usageTestSettings(),
		active: []vault.Entry{
			{Kind: "note", Size: 64 * 1024}, {Kind: "file", Size: 128 * 1024}, {Kind: "directory"},
		},
		trash: []vault.TrashRecord{{Entry: vault.Entry{Kind: "note", Size: 64 * 1024}, Purging: true}},
	}
	var out bytes.Buffer
	if err := usage(s, &out); err != nil {
		t.Fatal(err)
	}

	want := [][]string{
		{"ALL", "4", "256.0K", "768.0K", "25.00%"},
		{"note", "2", "128.0K", "768.0K", "12.50%"},
		{"file", "1", "128.0K", "768.0K", "12.50%"},
		{"dir", "1", "0B", "768.0K", "0.00%"},
	}
	if got := usageTestRows(t, out.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("集計結果が異なります: %v, want %v", got, want)
	}

	for _, hint := range []string{"ゴミ箱: 1件 64.0K", "全TYPE共通", "登録件数"} {
		if !strings.Contains(out.String(), hint) {
			t.Fatal("集計基準の説明がありません", hint)
		}
	}
}

// TestUsageEmptyAndFullは空でも全TYPEを表示し、容量上限ちょうどで残量0・使用率100%になることを検証する。
func TestUsageEmptyAndFull(t *testing.T) {
	for _, full := range []bool{false, true} {
		s := usageTestStore{settings: usageTestSettings()}
		if full {
			s.active = []vault.Entry{{Kind: "file", Size: vault.MiB}}
		}

		var out bytes.Buffer
		if err := usage(s, &out); err != nil {
			t.Fatal(err)
		}

		rows := usageTestRows(t, out.String())
		if full {
			if !reflect.DeepEqual(rows[0], []string{"ALL", "1", "1.0M", "0B", "100.00%"}) {
				t.Fatal("上限ちょうどの集計が不正です", rows)
			}
		} else {
			for _, row := range rows {
				if !reflect.DeepEqual(row[1:], []string{"0", "0B", "1.0M", "0.00%"}) {
					t.Fatal("空の使用量が不正です", rows)
				}
			}
		}
	}
}

// TestUsageSizeUnitsは容量のB・K・M・G・T表記と、1TiBの上限表示を検証する。
func TestUsageSizeUnits(t *testing.T) {
	for _, tc := range []struct {
		size int64
		want string
	}{
		{0, "0B"}, {1023, "1023B"}, {1024, "1.0K"}, {vault.MiB, "1.0M"},
		{vault.GiB, "1.0G"}, {vault.TiB, "1.0T"}, {vault.MiB - 1, "1.0M"},
	} {
		if got := formatSize(tc.size); got != tc.want {
			t.Fatalf("%dの容量表記が異なります: %q", tc.size, got)
		}
	}

	summary := usageSummary{settings: vault.DefaultSettings()}
	summary.settings.MaxTotalSize = vault.TiB
	summary.total = usageAmount{files: 64, used: 512 * vault.GiB}
	summary.byType[1] = summary.total
	var out bytes.Buffer
	if err := writeUsage(&out, summary); err != nil {
		t.Fatal(err)
	}

	if rows := usageTestRows(t, out.String()); rows[0][2] != "512.0G" || rows[0][3] != "512.0G" || rows[0][4] != "50.00%" || !strings.Contains(out.String(), "上限: 1.0T") {
		t.Fatal("大容量の表記が不正です", out.String())
	}
}

// TestUsageRejectsInvalidMetadataは走査の最終照合失敗や不正値を、集計途中の出力なしで報告することを検証する。
func TestUsageRejectsInvalidMetadata(t *testing.T) {
	for _, reason := range []string{"active", "trash", "kind", "negative", "item_limit", "total_limit", "count_limit", "settings"} {
		t.Run(reason, func(t *testing.T) {
			s := usageTestStore{settings: usageTestSettings(), active: []vault.Entry{{Kind: "note", Size: 1}}}
			switch reason {
			case "active":
				s.activeErr = errors.New("active validation failed")
			case "trash":
				s.trashErr = errors.New("trash validation failed")
			case "kind":
				s.active[0].Kind = "invalid"
			case "negative":
				s.active[0].Size = -1
			case "item_limit":
				s.active[0].Size = vault.MiB + 1
			case "total_limit":
				s.active = []vault.Entry{{Kind: "note", Size: 600 * 1024}, {Kind: "file", Size: 600 * 1024}}
			case "count_limit":
				s.settings.MaxEntries = 1
				s.active = append(s.active, vault.Entry{Kind: "file"})
			case "settings":
				s.settings.MaxTotalSize = 0
			}

			var out bytes.Buffer
			if err := usage(s, &out); err == nil || out.Len() != 0 {
				t.Fatal("不正な索引から使用量を表示しました", err, out.String())
			}
		})
	}
}

// usageErrorWriterは出力先のエラーまたは短い書き込みを再現する。
type usageErrorWriter struct{ short bool }

// Writeは書き込み失敗を返し、表示側が成功と誤認しないか検証可能にする。
func (w usageErrorWriter) Write([]byte) (int, error) {
	if w.short {
		return 0, nil
	}

	return 0, io.ErrClosedPipe
}

// TestUsageOutputErrorsは出力エラーと短い書き込みを呼び出し元へ返すことを検証する。
func TestUsageOutputErrors(t *testing.T) {
	for _, short := range []bool{false, true} {
		want := io.ErrClosedPipe
		if short {
			want = io.ErrShortWrite
		}

		if err := usage(usageTestStore{settings: usageTestSettings()}, usageErrorWriter{short: short}); !errors.Is(err, want) {
			t.Fatal("出力エラーを正しく返しません", err)
		}
	}
}

// TestUsageCLIは通常・ゴミ箱・ディレクトリをCLIで登録し、実際のtarサイズと件数・空き容量を照合する。
func TestUsageCLI(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init", "--max-total-mib", "1", "--max-item-mib", "1")
	c.must(strings.Repeat("n", 1024), "note", "memo")
	c.must(strings.Repeat("t", 32), "note", "trash-note")
	source := filepath.Join(c.parent, "file.bin")
	if err := os.WriteFile(source, bytes.Repeat([]byte{1}, 512), 0600); err != nil {
		t.Fatal(err)
	}
	c.must("", "add", "attachment", source)

	directory := filepath.Join(c.parent, "project")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "data.txt"), []byte("directory"), 0600); err != nil {
		t.Fatal(err)
	}
	c.must("", "add", "project", directory)
	archive := filepath.Join(c.parent, "project.tar")
	c.must("", "get", "--output", archive, "project")
	info, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}

	c.must("", "rm", "trash-note")
	out := c.must("", "usage")
	rows := usageTestRows(t, out)
	total := 1024 + 32 + 512 + info.Size()
	if rows[0][1] != "4" || rows[0][2] != formatSize(total) || rows[0][3] != formatSize(vault.MiB-total) || rows[1][1] != "2" || rows[2][1] != "1" || rows[3][1] != "1" || rows[3][2] != formatSize(info.Size()) || !strings.Contains(out, "ゴミ箱: 1件 32B") {
		t.Fatal("CLIの使用量が登録内容と一致しません", out)
	}

	c.must("", "trash", "restore", "trash-note")
	if restored := usageTestRows(t, c.must("", "usage")); !reflect.DeepEqual(rows, restored) {
		t.Fatal("復元で容量や件数が変わりました")
	}

	c.must("", "rm", "trash-note")
	c.must("", "trash", "empty", "--yes")
	rows = usageTestRows(t, c.must("", "usage"))
	if rows[0][1] != "3" || rows[0][2] != formatSize(total-32) || rows[1][1] != "1" {
		t.Fatal("完全削除後に使用量が解放されません", rows)
	}
}

// TestUsageDoesNotReadBodiesは本文ファイルが破損していても索引の使用量を表示し、認証は必要なことを検証する。
func TestUsageDoesNotReadBodies(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("body", "note", "memo")
	objects, err := os.ReadDir(filepath.Join(c.dir, ".ovault-objects"))
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		if err := os.WriteFile(filepath.Join(c.dir, ".ovault-objects", object.Name()), []byte("broken"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	if rows := usageTestRows(t, c.must("", "usage")); rows[0][1] != "1" || rows[0][2] != "4B" {
		t.Fatal("本文の状態で集計値が変わりました", rows)
	}

	if err := os.WriteFile(c.password, []byte("wrong-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := c.run("", "usage"); err == nil || out != "" {
		t.Fatal("認証失敗で使用量を表示しました", err, out)
	}
}

// TestUsageOptionsは引数・固有フラグなしで利用し、対象外の指定を拒否することを検証する。
func TestUsageOptions(t *testing.T) {
	if _, cmd, err := parse([]string{"usage"}, io.Discard); err != nil || cmd.name != "usage" {
		t.Fatal("usageを解析できません", err)
	}

	for _, args := range [][]string{{"usage", "extra"}, {"usage", "--reverse"}, {"usage", "--updated"}, {"usage", "--replace"}, {"usage", "--yes"}} {
		if _, _, err := parse(args, io.Discard); err == nil {
			t.Fatal("usageで用途外の指定を受理しました", args)
		}
	}
}
