package main

import (
	"fmt"
	"os"

	"oreno-vault/internal/authcache"
	"oreno-vault/internal/cli"
)

var appVersion = "dev"

// mainは認証キャッシュ用の補助プロセスと通常のCLIを起動引数で振り分ける。補助プロセスの秘密情報は引数に含めず、
// 継承パイプから受け取り、失敗時は終了コード1を返す。
func main() {
	if len(os.Args) == 3 && os.Args[1] == authcache.HelperCommand {
		if err := authcache.RunHelper(os.Args[2]); err != nil {
			os.Exit(1)
		}

		return
	}

	if err := cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, appVersion); err != nil {
		fmt.Fprintln(os.Stderr, "ovault:", err)
		os.Exit(cli.ExitCode(err))
	}
}
