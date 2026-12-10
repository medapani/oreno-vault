package cli

import _ "embed"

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

	switch args[0] {
	case "--zsh":
		return zshCompletion
	case "--bash":
		return bashCompletion
	case "--powershell":
		return powerShellCompletion
	default:
		return ""
	}
}
