package cli

import (
	_ "embed"
	"flag"
	"strings"
)

// 補完候補は固定のCLI仕様から提供する。登録名やパスワードなどの利用者データはシェルコードに含めない。
//
//go:embed completion.zsh
var zshCompletion string

//go:embed completion.bash
var bashCompletion string

//go:embed completion.ps1
var powerShellCompletion string

// completionScriptは単独の補完オプションに組み込みスクリプトを返す。
// 追加引数は通常の引数検証に委ね、補完の読み込みをVaultの操作と混在させない。
func completionScript(args []string) string {
	if len(args) != 1 {
		return ""
	}

	var script string
	switch args[0] {
	case "-zsh", "--zsh":
		script = zshCompletion
	case "-bash", "--bash":
		script = bashCompletion
	case "-powershell", "--powershell":
		script = powerShellCompletion
	default:
		return ""
	}

	return strings.ReplaceAll(script, "@OVAULT_OPTIONS@", completionOptions())
}

// completionOptionsはCLIと同じフラグ定義を、各シェルが読む「コマンド:オプション」の行に変換する。
// 値を取るフラグには = を付与する。既定値や実行時の引数はシェルコードに渡さない。
func completionOptions() string {
	var table strings.Builder
	global := flag.NewFlagSet("ovault", flag.ContinueOnError)
	bindGlobalFlags(global, &options{}, new(bool))
	writeCompletionOptions(&table, "global", global, "-bash -powershell -zsh")

	for _, name := range strings.Fields("init note add list usage backup restore verify get rename rm trash passwd config lock balse help version") {
		cmd := command{name: name, trashAction: "list"}
		flags := flag.NewFlagSet(name, flag.ContinueOnError)
		if _, err := bindCommandFlags(flags, &cmd); err == nil {
			writeCompletionOptions(&table, "command-"+name, flags, "")
		}
	}

	for _, action := range []string{"list", "restore", "empty"} {
		cmd := command{name: "trash", trashAction: action}
		flags := flag.NewFlagSet("trash", flag.ContinueOnError)
		if _, err := bindCommandFlags(flags, &cmd); err == nil {
			writeCompletionOptions(&table, "trash-"+action, flags, "")
		}
	}

	return strings.TrimSuffix(table.String(), "\n")
}

// writeCompletionOptionsは英小文字とハイフンで構成される固定フラグ名だけを書き出す。
// シェル文法に使われる引用符などが、将来のフラグ追加でデータ行に入り込まないようにする。
func writeCompletionOptions(table *strings.Builder, scope string, flags *flag.FlagSet, extra string) {
	table.WriteString(scope + ":-help")
	flags.VisitAll(func(f *flag.Flag) {
		if strings.Trim(f.Name, "abcdefghijklmnopqrstuvwxyz-") != "" {
			return
		}

		table.WriteString(" -" + f.Name)
		if value, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !value.IsBoolFlag() {
			table.WriteByte('=')
		}
	})

	if extra != "" {
		table.WriteString(" " + extra)
	}
	table.WriteByte('\n')
}
