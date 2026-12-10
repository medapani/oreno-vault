package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/vault"
)

const help = `個人用Vault — メモ・ファイルを暗号化して保管

使い方:
  ovault [共通オプション] コマンド [コマンドオプション] [引数]
  ovault -zsh               zsh用の補完スクリプトを出力
  ovault -bash              Bash用の補完スクリプトを出力
  ovault -powershell        PowerShell用の補完スクリプトを出力

コマンド:
  init [設定オプション]      ウィザードで初期化。なければ鍵も生成
  note [-replace] 名前      編集画面で作成。-replaceで既存メモを編集
  add [-replace] 名前 パス  ファイル・ディレクトリを登録（tar）
  list [並び順] [検索文字列] 一覧を表示。既定はNAME昇順、部分一致で絞り込み
  usage                      全体・TYPE別の件数、使用量、残量、使用率
  backup 保存先              新規フォルダに暗号化バックアップを作成
  restore 復元先             -dirで指定したバックアップから新規フォルダへ復元
  verify [-full]             索引と本文の存在・サイズを検査。-fullは全本文を認証
  get [-output パス] 名前   取り出し。ファイル・dirは-output必須
  rename 旧名 新名          通常登録の名前を変更（同名への上書き不可）
  rm 名前                    確認なしでゴミ箱へ移動
  trash [list [検索文字列]]   ゴミ箱を一覧表示（UPDATEDは削除日時）
  trash restore 名前         同名履歴の最新を復元（既存名は拒否）
  trash empty [-yes]         ゴミ箱を完全削除（通常は端末でyes確認）
  passwd                     マスターパスワードを変更
  config [設定オプション]    設定変更。記憶時間以外は拡張のみ
  lock                       このユーザーの全認証キャッシュを消去
  balse                      データ・設定・鍵を削除（端末でyes確認必須）
  help                       このヘルプを表示
  version                    バージョンを表示

共通オプション（コマンドより前に指定）:
  -dir パス                 保存先（既定: ~/.local/share/ovault）
  -key-file パス            32バイト乱数鍵（既定: ~/.config/ovault-keys/personal.key）
  -password-file パス       自動実行用のパスワードファイル
  -new-password-file パス   passwd・config用の新パスワードファイル
  -no-cache                 認証キャッシュを使わずパスワードを入力
  -balse                    balseコマンドと同じ（他コマンドと併用不可）

設定オプション（init・configの後に指定）:
  -defaults                 init専用。ウィザードを省略
  -max-total-mib 数値       合計容量: 1〜1048576MiB、最大1TiB（既定100）
  -max-item-mib 数値        1件の容量: 1〜10240MiB、最大10GiB、合計以下（既定10）
  -max-entries 数値         最大登録件数: 1〜100000（既定10000）
  -min-password-length 数値 最小文字数: 6〜256（既定6）
  -cache-minutes 数値       記憶時間: 0〜1440分、0で無効（既定30）
config -showで現在値を表示。-defaultsはconfigでは使用不可。

一覧の並び順（listの後、検索文字列より前に指定）:
  -name                     NAME昇順（既定、大文字・小文字を区別）
  -updated                  UPDATEDの新しい順。同時刻はNAME昇順
  -reverse                  選択した順序全体を反転（両基準で使用可）
-nameと-updatedは併用できません。名前順はUTF-8のバイト順です。

ディレクトリの取り出し例（登録名: project）:
  ovault get -output project.tar project   tarファイルとして取り出す
  ovault get -output project project       新規ディレクトリへ直接展開する
-outputの出力先が拡張子.tarならtar出力（大文字・小文字は不問）、それ以外は展開。
ディレクトリ登録（listのTYPEがdir）の取り出しが対象です。既存の出力先は上書きしません。
add・getの進捗は標準エラーが端末の場合に表示します。端末へ直接表示するメモは進捗を省略します。

noteの端末入力はCtrl+Sで保存、Esc/Ctrl+Cで中止。リダイレクト・パイプは本文を直接登録。
ゴミ箱も容量・件数の上限に含みます。trash emptyで解放します。完全削除は復元できません。
容量・パスワード最小文字数はVaultごとに設定。macOS・Linuxは秘密ファイル0600、保存先0700。Windowsは所有者専用ACL。
設定した時間はパスワード入力を省略（既定30分）。lockで即時消去。
設定上限: 1件10GiB、合計1TiB、最大100,000件。macOS・Linux・Windowsのローカルディスク専用。
`

type options struct {
	dir             string
	keyFile         string
	passwordFile    string
	newPasswordFile string
	noCache         bool
}

type command struct {
	trashAction string
	name        string
	args        []string
	replace     bool
	full        bool
	yes         bool
	output      string
	init        initOptions
	config      configOptions
	list        listOptions
}

// Runは引数とパスを検証し、排他取得・鍵の読込・認証・コマンド実行・後始末を統括する。秘密ファイルがVault外にあり、
// 鍵と各パスワードファイルが別実体であることを確認し、終了時に保持した秘密を消去する。
// 補完スクリプトの出力・help・version・lock・balseは通常の認証経路を使わない。
func Run(args []string, in io.Reader, out, stderr io.Writer, version string) (result error) {
	if script := completionScript(args); script != "" {
		_, err := io.WriteString(out, script)
		return err
	}

	opts, cmd, err := parse(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(out, help)
		return err
	}

	if err != nil {
		return err
	}

	if cmd.name == "help" {
		_, err := io.WriteString(out, help)
		return err
	}

	if cmd.name == "version" {
		if version == "" {
			version = "dev"
		}

		_, err := fmt.Fprintln(out, version)
		return err
	}

	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errors.New("対応OSはmacOS・Linux・Windowsです")
	}

	if cmd.name == "lock" {
		if err := authcache.ForgetAll(); err != nil {
			return err
		}

		_, err := fmt.Fprintln(out, "すべてのVaultの認証キャッシュを消去しました。")
		return err
	}

	if opts.dir == "" || opts.keyFile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}

		// 省略されたパスだけをホーム配下の既定値で補う。
		if opts.dir == "" {
			opts.dir = filepath.Join(home, ".local", "share", "ovault")
		}

		if opts.keyFile == "" {
			opts.keyFile = filepath.Join(home, ".config", "ovault-keys", "personal.key")
		}
	}

	// 検証・作成・表示で同じパスを使い、リンクと「..」の組み合わせによる保存先の食い違いを防ぐ。
	opts.dir = filepath.Clean(opts.dir)
	opts.keyFile = filepath.Clean(opts.keyFile)
	if opts.passwordFile != "" {
		opts.passwordFile = filepath.Clean(opts.passwordFile)
	}

	if opts.newPasswordFile != "" {
		opts.newPasswordFile = filepath.Clean(opts.newPasswordFile)
	}

	if cmd.name == "balse" {
		return balse(opts, out)
	}

	s, err := vault.Open(opts.dir, cmd.name == "init")
	if err != nil {
		if cmd.name != "init" && errors.Is(err, os.ErrNotExist) {
			return missingVaultError(opts.dir)
		}

		return err
	}
	defer func() { result = errors.Join(result, s.Close()) }()

	if cmd.name != "init" {
		exists, err := s.Exists()
		if err != nil {
			return err
		}

		if !exists {
			return missingVaultError(opts.dir)
		}
	}

	for _, path := range []string{opts.keyFile, opts.passwordFile, opts.newPasswordFile} {
		if path != "" {
			if err := requireOutside(opts.dir, path); err != nil {
				return err
			}
		}
	}

	if err := requireSeparateSecrets(opts); err != nil {
		return err
	}

	if cmd.name == "init" {
		return initialize(s, opts, cmd, out, stderr)
	}

	key, err := loadKey(opts.keyFile)
	if err != nil {
		return err
	}
	defer clear(key)

	var cache passwordCache
	if (!opts.noCache && opts.passwordFile == "" && cmd.name != "restore") || cmd.name == "passwd" || cmd.name == "config" {
		cache, err = authcache.New(opts.dir, key)
		if err != nil {
			return err
		}
	}

	authCache := cache
	if opts.noCache || opts.passwordFile != "" {
		authCache = nil
	}

	password, err := authenticate(s, key, authCache, func() ([]byte, error) {
		return readPassword(opts.passwordFile, "パスワード: ", false)
	}, stderr)
	if err != nil {
		return err
	}
	defer clear(password)

	if cmd.name == "passwd" {
		// 保存結果にかかわらず、変更前のパスワードをキャッシュから除去する。
		if err := cache.Forget(); err != nil {
			fmt.Fprintf(stderr, "ovault: 変更前の認証キャッシュを消去できませんでした。パスワード変更は続行しますが、古い認証情報が期限まで残る可能性があります: %v\n", err)
			// 消去できないキャッシュへ新しいパスワードを送らない。
			opts.noCache = true
		}
	}

	return execute(s, opts, cmd, password, key, in, out, stderr)
}

// missingVaultErrorは保存先に既存Vaultがないことを明示し、上書きや暗黙の初期化を行わずinitの使い方を案内する。
func missingVaultError(dir string) error {
	return fmt.Errorf("保存フォルダ %q にovault.encが見つかりません。保存先を確認し、新規作成する場合は同じ-dir・-key-file指定でinitを実行してください", dir)
}

// bindGlobalFlagsはコマンドより前に指定するオプションを、引数解析とシェル補完で共有する。
func bindGlobalFlags(flags *flag.FlagSet, opts *options, reset *bool) {
	flags.StringVar(&opts.dir, "dir", "", "保存フォルダ")
	flags.StringVar(&opts.keyFile, "key-file", "", "キーファイル")
	flags.StringVar(&opts.passwordFile, "password-file", "", "パスワードファイル")
	flags.StringVar(&opts.newPasswordFile, "new-password-file", "", "新パスワードファイル")
	flags.BoolVar(&opts.noCache, "no-cache", false, "認証キャッシュを使わない")
	flags.BoolVar(reset, "balse", false, "Vaultと鍵を削除（yes確認必須）")
}

// bindCommandFlagsはコマンド固有のオプションを登録し、必要な位置引数の個数を返す。
// 引数解析とシェル補完が同じ名称と値の有無を参照する。
func bindCommandFlags(flags *flag.FlagSet, cmd *command) (int, error) {
	expected := 0

	switch cmd.name {
	case "init":
		flags.BoolVar(&cmd.init.defaults, "defaults", false, "設定ウィザードを省略")
		bindSettingsFlags(flags, &cmd.init)
	case "config":
		bindSettingsFlags(flags, &cmd.config.values)
		flags.BoolVar(&cmd.config.show, "show", false, "現在の設定を表示")
	case "note", "add":
		flags.BoolVar(&cmd.replace, "replace", false, "同名の登録を置き換える")
		expected = 1
		if cmd.name == "add" {
			expected = 2
		}
	case "rename":
		expected = 2
	case "backup", "restore":
		expected = 1
	case "verify":
		flags.BoolVar(&cmd.full, "full", false, "本文をすべて認証する")
	case "get":
		flags.StringVar(&cmd.output, "output", "", "出力先（ディレクトリ登録は拡張子.tarでtar出力、それ以外は展開）")
		expected = 1
	case "trash":
		switch cmd.trashAction {
		case "list":
		case "restore":
			expected = 1
		case "empty":
			flags.BoolVar(&cmd.yes, "yes", false, "完全削除の確認を省略")
		default:
			return 0, errors.New("trashにはlist・restore・emptyを指定してください")
		}
	case "rm":
		// 既存の自動実行を壊さないよう、-yesも確認不要の指定として受理する。
		flags.BoolVar(&cmd.yes, "yes", false, "互換用（rmの確認は常に不要）")
		expected = 1
	case "list":
		flags.BoolVar(&cmd.list.name, "name", false, "NAME昇順で表示（既定）")
		flags.BoolVar(&cmd.list.updated, "updated", false, "UPDATEDの新しい順で表示")
		flags.BoolVar(&cmd.list.reverse, "reverse", false, "選択した並び順を反転")
	case "usage", "passwd", "lock", "balse", "help", "version":
	default:
		return 0, fmt.Errorf("不明なコマンドです: %q", cmd.name)
	}

	return expected, nil
}

// parseは共通フラグ・コマンド固有フラグ・引数数・登録名を解析し、用途外の組み合わせを拒否する。
// 破壊的操作や置換を意図しないコマンドへ流用せず、設定の単位と上限も検証する。
func parse(args []string, stderr io.Writer) (options, command, error) {
	var opts options
	var reset bool
	global := flag.NewFlagSet("ovault", flag.ContinueOnError)
	global.SetOutput(stderr)
	bindGlobalFlags(global, &opts, &reset)
	global.Usage = func() {}
	if err := global.Parse(args); err != nil {
		return opts, command{}, err
	}

	commandArgs := global.Args()
	if reset {
		if len(commandArgs) != 0 {
			return opts, command{}, errors.New("-balseは他のコマンドと併用できません")
		}

		commandArgs = []string{"balse"}
	}

	if len(commandArgs) == 0 {
		return opts, command{name: "help"}, nil
	}

	cmd := command{name: commandArgs[0]}
	local := flag.NewFlagSet(cmd.name, flag.ContinueOnError)
	local.SetOutput(stderr)
	local.Usage = func() {}
	localArgs := commandArgs[1:]
	if cmd.name == "trash" {
		cmd.trashAction = "list"
		if len(localArgs) > 0 && localArgs[0] != "-h" && localArgs[0] != "--help" && localArgs[0] != "-help" {
			cmd.trashAction = localArgs[0]
			localArgs = localArgs[1:]
		}
	}

	expected, err := bindCommandFlags(local, &cmd)
	if err != nil {
		return opts, cmd, err
	}

	if err := local.Parse(localArgs); err != nil {
		return opts, cmd, err
	}

	if cmd.list.name && cmd.list.updated {
		return opts, cmd, errors.New("-nameと-updatedは併用できません")
	}

	cmd.args = local.Args()
	if cmd.name == "list" || cmd.name == "trash" && cmd.trashAction == "list" {
		if len(cmd.args) > 1 {
			return opts, cmd, fmt.Errorf("%sの検索文字列は1個まで指定できます。空白を含む場合は引用符で囲んでください", cmd.name)
		}
	} else if len(cmd.args) != expected {
		return opts, cmd, fmt.Errorf("%sの引数は%d個必要です。ovault helpを参照してください", cmd.name, expected)
	}

	if expected > 0 && cmd.name != "backup" && cmd.name != "restore" {
		if err := vault.ValidateName(cmd.args[0]); err != nil {
			return opts, cmd, err
		}
	}

	if cmd.name == "rename" {
		if err := vault.ValidateName(cmd.args[1]); err != nil {
			return opts, cmd, err
		}
	}

	if cmd.name == "restore" && opts.dir == "" {
		return opts, cmd, errors.New("restoreには復元元の-dirを指定してください")
	}

	if opts.newPasswordFile != "" && cmd.name != "passwd" && cmd.name != "config" {
		return opts, cmd, errors.New("-new-password-fileはpasswd・config専用です")
	}

	if cmd.name == "config" {
		cmd.config.fields = make(map[string]bool)
		local.Visit(func(f *flag.Flag) {
			if f.Name != "show" {
				cmd.config.fields[f.Name] = true
			}
		})
		if cmd.config.show && len(cmd.config.fields) > 0 {
			return opts, cmd, errors.New("config -showは設定変更と併用できません")
		}

		if cmd.config.show && opts.newPasswordFile != "" {
			return opts, cmd, errors.New("config -showはパスワード変更と併用できません")
		}
	}

	if cmd.name == "init" {
		itemSpecified := false
		local.Visit(func(f *flag.Flag) {
			if f.Name == "max-item-mib" {
				itemSpecified = true
			}
		})
		// 合計だけを小さくした場合、未指定の1件容量も合計以下にする。
		if !itemSpecified {
			cmd.init.itemMiB = min(cmd.init.itemMiB, cmd.init.totalMiB)
		}

		if _, err := cmd.init.settings(); err != nil {
			return opts, cmd, err
		}
	}

	return opts, cmd, nil
}

// initializeは初期設定と新パスワードを検証し、必要な鍵フォルダ・乱数鍵を用意してVaultを初期化する。
// 初期化結果が不確かな失敗でも生成鍵を削除せず、復号手段の喪失を避ける。完了時は鍵の保存先を通知する。
func initialize(s *vault.Store, opts options, cmd command, out, stderr io.Writer) error {
	exists, err := s.Exists()
	if err != nil {
		return err
	}

	if exists {
		return errors.New("Vaultは初期化済みです")
	}

	settings, err := initializationSettings(opts, cmd)
	if err != nil {
		return err
	}

	password, err := readPasswordWithSettings(opts.passwordFile, "新しいパスワード: ", true, settings)
	if err != nil {
		return err
	}
	defer clear(password)

	directoryCreated, err := ensureKeyDirectory(opts.dir, opts.keyFile)
	if err != nil {
		return err
	}

	keyCreated := false
	key, err := loadKey(opts.keyFile)
	if errors.Is(err, os.ErrNotExist) {
		key, err = createKey(opts.keyFile)
		keyCreated = err == nil
	}

	if err != nil {
		return err
	}
	defer clear(key)

	// 失敗時も生成したキーファイルを残す。保存が完了している可能性があるため。
	if err := s.Initialize(settings, password, key); err != nil {
		return err
	}

	rememberPassword(opts, key, password, s.Settings(), stderr)
	return reportInitialization(out, opts.keyFile, directoryCreated, keyCreated)
}

// executeは認証済みセッションで一覧・取得・登録・ゴミ箱・パスワード変更・設定変更を振り分ける。
// rmは確認なしでゴミ箱へ移し、完全削除の確認はゴミ箱側で行う。パスワード変更後は設定に応じてキャッシュを更新する。
func execute(s *vault.Store, opts options, cmd command, password, key []byte, in io.Reader, out, stderr io.Writer) error {
	switch cmd.name {
	case "list":
		filter := ""
		if len(cmd.args) == 1 {
			filter = cmd.args[0]
		}

		return list(s, out, filter, cmd.list)
	case "usage":
		return usage(s, out)
	case "backup", "restore":
		return copyVault(s, opts.dir, cmd, out)
	case "verify":
		return verifyVault(s, cmd.full, out)
	case "get":
		entry, err := s.Entry(cmd.args[0])
		if err != nil {
			return err
		}
		defer clear(entry.Key)

		return export(s, entry, cmd.output, out, stderr)
	case "note", "add":
		if cmd.name == "note" && isTerminalInput(in) {
			return editNote(s, cmd.args[0], cmd.replace, stderr, runNoteEditor)
		}

		return register(s, cmd, in, stderr)
	case "rename":
		if err := s.Rename(cmd.args[0], cmd.args[1]); err != nil {
			return err
		}

		if cmd.args[0] == cmd.args[1] {
			_, err := fmt.Fprintln(out, "名前は同じです。変更はありません。")
			return err
		}

		_, err := fmt.Fprintf(out, "%qから%qへ名前を変更しました。\n", cmd.args[0], cmd.args[1])
		return err
	case "rm":
		name := cmd.args[0]
		if err := s.Delete(name); err != nil {
			return err
		}

		_, err := fmt.Fprintf(out, "%qをゴミ箱へ移動しました。\n", name)
		return err
	case "trash":
		return executeTrash(s, cmd, password, key, out)
	case "passwd":
		next, err := readPasswordWithSettings(opts.newPasswordFile, "新しいパスワード: ", true, s.Settings())
		if err != nil {
			return err
		}
		defer clear(next)

		if err := s.ChangeSettings(s.Settings(), next, key); err != nil {
			return err
		}

		rememberPassword(opts, key, next, s.Settings(), stderr)
		return nil
	case "config":
		return configure(s, opts, cmd.config, password, key, out, stderr)
	}

	return errors.New("未対応のコマンドです")
}

// registerはメモ入力と通常ファイルを逐次登録し、ディレクトリの場合はtar生成へ振り分ける。
// 通常ファイルはOS別の安全なオープンを経由し、置換は明示されたフラグに従う。
func register(s *vault.Store, cmd command, in io.Reader, stderr io.Writer) error {
	if cmd.name == "note" {
		return s.Put(cmd.args[0], "note", in, cmd.replace)
	}

	source := filepath.Clean(cmd.args[1])
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return trackTransfer(stderr, "登録", unknownTransferSize, func(p *transferProgress) error {
			return registerDirectory(s, cmd, source, p)
		})
	}

	f, err := openRegularFile(source)
	if err != nil {
		return err
	}
	defer f.Close()

	// 容量判定と進捗には、パスの再検査を避けて実際に開いたファイルのサイズを使う。
	info, err = f.Stat()
	if err != nil {
		return err
	}
	return trackTransfer(stderr, "登録", info.Size(), func(p *transferProgress) error {
		return s.PutSized(cmd.args[0], "file", p.reader(f), info.Size(), cmd.replace)
	})
}

// exportはメモの標準出力・排他的なファイル出力・ディレクトリ展開を種類に応じて選ぶ。通常ファイルは出力先必須とし、
// ファイル出力時は失敗した部分出力を後片付けする。端末へ直接表示するメモには進捗を重ねない。
func export(s *vault.Store, entry vault.Entry, path string, out, stderr io.Writer) error {
	if path == "" && entry.Kind == "file" {
		return errors.New("ファイルの取り出しには-outputを指定してください")
	}
	if path == "" && entry.Kind == "note" && isTransferTerminal(out) {
		return s.CopyTo(entry, out)
	}

	return trackTransfer(stderr, "取得", entry.Size, func(p *transferProgress) error {
		copyBody := func(w io.Writer) error { return s.CopyTo(entry, p.writer(w)) }
		if entry.Kind == "directory" {
			return exportDirectory(path, entry.Size, copyBody)
		}
		if path != "" {
			return writeExclusiveFrom(path, copyBody)
		}
		return copyBody(out)
	})
}
