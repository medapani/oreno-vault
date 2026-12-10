# カーソルより前の構文だけを調べ、入力された式や引数を評価せずに固定の候補を返す。
# 補完時は ovault を再実行せず、Vault や秘密ファイルにもアクセスしない。
Register-ArgumentCompleter -Native -CommandName ovault, ovault.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $prefix = [string]$wordToComplete
    $wordStart = $cursorPosition - $prefix.Length
    $subcommand = ''
    $skipValue = $false
    $endOfOptions = $false

    for ($i = 1; $i -lt $commandAst.CommandElements.Count; $i++) {
        $element = $commandAst.CommandElements[$i]
        if ($element.Extent.EndOffset -gt $wordStart) {
            break
        }

        if ($skipValue) {
            $skipValue = $false
            continue
        }

        $token = $element.Extent.Text
        if ($element -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $token = $element.Value
        }

        if (-not $endOfOptions -and -not $subcommand -and $token.StartsWith('-')) {
            if ($token -ceq '--') {
                $endOfOptions = $true
            } elseif ($token -cmatch '^--?(dir|key-file|password-file|new-password-file)$') {
                $skipValue = $true
            } elseif ($token -cnotmatch '^(--?(dir|key-file|password-file|new-password-file)=|--?no-cache($|=))') {
                return
            }
            continue
        }

        if ($subcommand) {
            return
        }
        $subcommand = $token
    }

    if ($skipValue) {
        return
    }

    if (-not $subcommand) {
        $candidates = 'init', 'note', 'add', 'list', 'usage', 'backup', 'restore', 'verify', 'get',
            'rename', 'rm', 'trash', 'passwd', 'config', 'lock', 'balse', 'help', 'version'
    } elseif ($subcommand -ceq 'trash') {
        $candidates = 'list', 'restore', 'empty'
    } else {
        return
    }

    foreach ($candidate in $candidates) {
        if ($candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            [System.Management.Automation.CompletionResult]::new(
                $candidate, $candidate, 'ParameterValue', $candidate
            )
        }
    }
}
