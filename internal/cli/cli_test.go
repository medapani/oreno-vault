package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"oreno-vault/internal/platformfs"
	"oreno-vault/internal/vault"
)

// privateTestDirは一時領域にOS別の非公開ディレクトリを作り、秘密ファイルの権限検証を実利用と同じ条件で行う。
func privateTestDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private")
	if err := platformfs.MkdirAllPrivate(path); err != nil {
		t.Fatal(err)
	}

	return path
}

type testCLI struct {
	t                          *testing.T
	base                       []string
	dir, key, password, parent string
}

// newTestCLIは保存先・鍵・パスワードファイルを一時領域へ分離したCLI試験環境を作る。
// 実利用の既定パスと認証キャッシュを使わない。
func newTestCLI(t *testing.T) *testCLI {
	t.Helper()
	parent := privateTestDir(t)
	c := &testCLI{t: t, parent: parent, dir: filepath.Join(parent, "store"), key: filepath.Join(parent, "key"), password: filepath.Join(parent, "password")}
	if err := os.WriteFile(c.password, []byte("abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}

	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", c.password}
	return c
}

// runはテスト専用パスと文字列入力でCLIを実行し、通常出力とエラーを返す。標準エラーはバッファへ分離して端末を汚さない。
func (c *testCLI) run(input string, args ...string) (string, error) {
	c.t.Helper()
	var out, stderr bytes.Buffer
	err := Run(append(append([]string{}, c.base...), args...), strings.NewReader(input), &out, &stderr, "test")
	return out.String(), err
}

// mustはCLIの成功を必須として実行し、失敗した場合は引数と原因をテストへ報告する。
func (c *testCLI) must(input string, args ...string) string {
	c.t.Helper()
	out, err := c.run(input, args...)
	if err != nil {
		c.t.Fatalf("%v: %v", args, err)
	}

	return out
}

// TestCLILifecycleは初期化・メモとファイルの登録・置換・一覧・取得・ゴミ箱移動を通し、
// 重複登録・不正UTF-8・出力上書き・再初期化も拒否することを検証する。
func TestCLILifecycle(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	key, err := os.ReadFile(c.key)
	if err != nil || len(key) != 32 {
		t.Fatal("32バイトの鍵が生成されませんでした", err)
	}

	c.must("日本語メモ\n", "note", "日記")
	if got := c.must("", "get", "日記"); got != "日本語メモ\n" {
		t.Fatalf("メモが一致しません: %q", got)
	}

	if _, err := c.run("消してはいけない", "note", "日記"); err == nil {
		t.Fatal("同名の登録を拒否しませんでした")
	}

	if got := c.must("", "get", "日記"); got != "日本語メモ\n" {
		t.Fatal("重複登録で既存データが変わりました")
	}

	c.must("更新済み", "note", "--replace", "日記")
	if got := c.must("", "get", "日記"); got != "更新済み" {
		t.Fatal("更新されませんでした")
	}

	if _, err := c.run(string([]byte{0xff}), "note", "invalid"); err == nil {
		t.Fatal("UTF-8以外のメモが登録されました")
	}

	input := filepath.Join(c.parent, "input.bin")
	content := []byte{0, 1, 2, 255, 10}
	if err := os.WriteFile(input, content, 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "add", "添付", input)
	if _, err := c.run("", "get", "添付"); err == nil {
		t.Fatal("バイナリの標準出力を許可しました")
	}

	output := filepath.Join(c.parent, "output.bin")
	c.must("", "get", "--output", output, "添付")
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal("バイナリが一致しません", err)
	}

	if _, err := c.run("", "get", "--output", output, "日記"); err == nil {
		t.Fatal("既存ファイルを上書きしました")
	}

	got, err = os.ReadFile(output)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal("出力ファイルが破損しました", err)
	}

	listing := c.must("", "list")
	if !strings.Contains(listing, "添付") || !strings.Contains(listing, "日記") {
		t.Fatal("一覧が不完全です", listing)
	}

	c.must("", "rm", "日記")
	if _, err := c.run("", "get", "日記"); err == nil {
		t.Fatal("削除したメモが残っています")
	}

	if _, err := c.run("", "init"); err == nil {
		t.Fatal("再初期化を許可しました")
	}

	c.must("", "get", "--output", filepath.Join(c.parent, "still.bin"), "添付")
}

// TestDefaultKeyFileは既定・明示保存先・明示鍵の組み合わせで鍵の生成場所を確認し、
// 既定鍵で登録と取得ができること、新しいファイル名だけを生成して旧パスへ書き込まないことを検証する。
func TestDefaultKeyFile(t *testing.T) {
	for _, mode := range []string{"default_paths", "explicit_dir", "explicit_key"} {
		t.Run(mode, func(t *testing.T) {
			c := newTestCLI(t)
			t.Setenv("HOME", c.parent)
			t.Setenv("USERPROFILE", c.parent)
			defaultKey := filepath.Join(c.parent, ".config", "ovault-keys", "personal.key")
			c.base = []string{"--password-file", c.password}
			if mode == "explicit_dir" {
				c.base = append(c.base, "--dir", c.dir)
			} else {
				c.dir = filepath.Join(c.parent, ".local", "share", "ovault")
			}

			if mode == "explicit_key" {
				// 既定パスに不正な鍵があっても、明示した鍵を優先する。
				if err := os.MkdirAll(filepath.Dir(defaultKey), 0700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(defaultKey, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}

				c.base = append(c.base, "--key-file", c.key)
			} else {
				c.key = defaultKey
			}

			c.must("", "init")
			key, err := os.ReadFile(c.key)
			if err != nil || len(key) != vault.KeySize {
				t.Fatal("期待した保存先に鍵が生成されませんでした", err)
			}

			c.must("日記", "note", "nikki")
			if got := c.must("", "get", "nikki"); got != "日記" {
				t.Fatalf("鍵を指定せずに保存・取得できませんでした: %q", got)
			}

			// 新しい既定パスに実データを作り、旧名へ分散していないことも確認する。
			for _, name := range []string{"ovault.enc", ".ovault.lock", ".ovault-objects"} {
				if _, err := os.Lstat(filepath.Join(c.dir, name)); err != nil {
					t.Fatalf("新しい保存名%sが作られていません: %v", name, err)
				}
			}

			for _, path := range []string{
				filepath.Join(c.dir, "vault.enc"),
				filepath.Join(c.dir, ".vault.lock"),
				filepath.Join(c.dir, ".vault-objects"),
				filepath.Join(c.parent, ".local", "share", "vault"),
				filepath.Join(c.parent, ".config", "vault-keys"),
			} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("旧保存先%sが作られています: %v", path, err)
				}
			}
		})
	}
}

// TestExplicitPathsWithoutHomeはホームを解決できない環境でも保存先と鍵を明示すればCLIを使えることを確認する。
func TestExplicitPathsWithoutHome(t *testing.T) {
	c := newTestCLI(t)
	t.Setenv("HOME", "")
	c.must("", "init")
	c.must("メモ", "note", "memo")
}

// TestMissingVaultGuidanceは保存先や索引がない場合に対象パスとinitの案内を返し、
// 初期化後は通常登録できることを検証する。
func TestMissingVaultGuidance(t *testing.T) {
	for _, createDir := range []bool{false, true} {
		c := newTestCLI(t)
		if createDir {
			if err := os.Mkdir(c.dir, 0700); err != nil {
				t.Fatal(err)
			}
		}

		// 鍵も未作成の状態で、パスワード入力より先に初期化を案内する。
		_, err := c.run("メモ", "note", "nikki")
		if err == nil || !strings.Contains(err.Error(), "ovault.encが見つかりません") || !strings.Contains(err.Error(), "init") || !strings.Contains(err.Error(), c.dir) {
			t.Fatalf("保存先と初期化の案内がありません: %v", err)
		}

		c.must("", "init")
		c.must("メモ", "note", "nikki")
		if got := c.must("", "get", "nikki"); got != "メモ" {
			t.Fatalf("初期化後に保存できませんでした: %q", got)
		}
	}
}

// TestPasswordChangeAndWrongKeyはパスワード変更後の内容保持と旧パスワードの無効化、別キーファイルの拒否を検証する。
func TestPasswordChangeAndWrongKey(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("keep", "note", "memo")
	next := filepath.Join(c.parent, "new-password")
	if err := os.WriteFile(next, []byte("新しい合言葉"), 0600); err != nil {
		t.Fatal(err)
	}

	c.must("", "--new-password-file", next, "passwd")
	if _, err := c.run("", "get", "memo"); err == nil {
		t.Fatal("変更前のパスワードで復号できました")
	}

	c.base = []string{"--dir", c.dir, "--key-file", c.key, "--password-file", next}
	if got := c.must("", "get", "memo"); got != "keep" {
		t.Fatal("パスワード変更で内容が変わりました")
	}

	if err := os.WriteFile(c.key, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "list"); err == nil {
		t.Fatal("違うキーファイルで復号できました")
	}
}

// TestPrivateFilesAndKeyLocationは公開された秘密ファイルとVault内の鍵を拒否することを検証する。
// Vaultへのリンク経由の鍵配置と秘密ファイルのリンクも拒否することを確認する。
func TestPrivateFilesAndKeyLocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX権限の検証。WindowsのACLは専用テストで検証する")
	}

	c := newTestCLI(t)
	if err := os.Chmod(c.password, 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "init"); err == nil {
		t.Fatal("公開されたパスワードファイルを許可しました")
	}

	if err := os.Chmod(c.password, 0600); err != nil {
		t.Fatal(err)
	}

	c.base = []string{"--dir", c.dir, "--key-file", filepath.Join(c.dir, "key"), "--password-file", c.password}
	if _, err := c.run("", "init"); err == nil {
		t.Fatal("Vault内のキーファイルを許可しました")
	}

	alias := filepath.Join(c.parent, "alias")
	if err := os.Symlink(c.dir, alias); err != nil {
		if os.IsPermission(err) {
			t.Skip("シンボリックリンク作成権限がありません")
		}

		t.Fatal(err)
	}

	c.base = []string{"--dir", c.dir, "--key-file", filepath.Join(alias, "key"), "--password-file", c.password}
	if _, err := c.run("", "init"); err == nil {
		t.Fatal("Vaultへのリンク経由で鍵を保存しました")
	}

	link := filepath.Join(c.parent, "password-link")
	if err := os.Symlink(c.password, link); err != nil {
		if os.IsPermission(err) {
			t.Skip("シンボリックリンク作成権限がありません")
		}

		t.Fatal(err)
	}

	if _, err := readPrivateFile(link, 1026); err == nil {
		t.Fatal("秘密情報ファイルのリンクを許可しました")
	}
}

// TestHelpAndArgumentErrorsはヘルプと既定バージョンを表示でき、
// 不明なコマンドや引数の数・用途違反を拒否することを確認する。
func TestHelpAndArgumentErrors(t *testing.T) {
	var version bytes.Buffer
	if err := Run([]string{"version"}, strings.NewReader(""), &version, &version, ""); err != nil || version.String() != "dev\n" {
		t.Fatal("タグのないビルドでバージョンが表示されません", err)
	}

	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"note", "--help"}} {
		var out bytes.Buffer
		if err := Run(args, strings.NewReader(""), &out, &out, "test"); err != nil || !strings.Contains(out.String(), "使い方") {
			t.Fatal(args, err)
		}
	}

	for _, args := range [][]string{{"unknown"}, {"note"}, {"add", "one"}, {"get", "--bad", "one"}, {"list", "extra", "argument"}} {
		if err := Run(args, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, "test"); err == nil {
			t.Fatal("引数エラーを検出しませんでした", args)
		}
	}
}

// TestShellCompletionは各シェルのスクリプトだけを標準出力に出し、コマンドとの併用を拒否することを確認する。
func TestShellCompletion(t *testing.T) {
	cases := []struct {
		option       string
		registration string
	}{
		{"-zsh", "compdef _ovault ovault"},
		{"-bash", "-F _ovault_bash_complete ovault ovault.exe"},
		{"-powershell", "Register-ArgumentCompleter -Native -CommandName ovault, ovault.exe"},
	}

	for _, tc := range cases {
		t.Run(tc.option, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if err := Run([]string{tc.option}, strings.NewReader(""), &out, &stderr, "test"); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.registration) || stderr.Len() != 0 {
				t.Fatal("標準出力に補完スクリプトだけを出力できませんでした", stderr.String())
			}
			for _, scope := range []string{"command-get:-help -output=\n", "trash-empty:-help -yes", "command-list:-help -name -reverse -updated\n"} {
				if !strings.Contains(out.String(), scope) {
					t.Fatalf("補完スクリプトに %q がありません", scope)
				}
			}

			previous := "-" + tc.option
			var previousOut bytes.Buffer
			if err := Run([]string{previous}, strings.NewReader(""), &previousOut, &stderr, "test"); err != nil || previousOut.String() != out.String() || stderr.Len() != 0 {
				t.Fatalf("以前の補完オプション %s から同じスクリプトを取得できませんでした: %v", previous, err)
			}

			for _, args := range [][]string{{tc.option, "version"}, {"version", tc.option}, {previous, "version"}} {
				out.Reset()
				stderr.Reset()
				if err := Run(args, strings.NewReader(""), &out, &stderr, "test"); err == nil || out.Len() != 0 {
					t.Fatal("補完オプションとコマンドを併用できました", args)
				}
			}
		})
	}
}

// TestHardLinkedSecretsRejectedはVault内にも別名を持つ鍵のハードリンクを拒否し、
// 保存先分離をパス表記だけで判断しないことを検証する。
func TestHardLinkedSecretsRejected(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	inside := filepath.Join(c.dir, "key-copy")
	if err := os.Link(c.key, inside); err != nil {
		t.Fatal(err)
	}

	if _, err := c.run("", "list"); err == nil {
		t.Fatal("Vault内にもハードリンクのある鍵を許可しました")
	}
}

// TestOversizeInputDoesNotChangeVaultは設定容量を超えるストリーミング入力を拒否し、
// 保存済みデータが変わらないことを検証する。
func TestOversizeInputDoesNotChangeVault(t *testing.T) {
	c := newTestCLI(t)
	c.must("", "init")
	c.must("keep", "note", "memo")
	path := filepath.Join(c.dir, "ovault.enc")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.run(strings.Repeat("x", int(vault.DefaultSettings().MaxItemSize)+1), "note", "--replace", "memo"); err == nil {
		t.Fatal("容量超過を許可しました")
	}

	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("容量超過で既存Vaultが変更されました", err)
	}
}

// TestPasswordFileLineEndingsはパスワードファイル末尾のLF・CRLFを1つだけ除き、
// 末尾空白などの有効な内容は保持することを確認する。
func TestPasswordFileLineEndings(t *testing.T) {
	path := filepath.Join(privateTestDir(t), "password")

	for _, tc := range []struct{ input, expected string }{
		{"abcdef\n", "abcdef"},
		{"abcdef\r\n", "abcdef"},
		{" abcdef ", " abcdef "},
		{"abcdef\r", "abcdef\r"},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}

		got, err := readPassword(path, "", false)
		if err != nil || string(got) != tc.expected {
			t.Fatalf("%q: got %q, %v", tc.input, got, err)
		}
	}
}
