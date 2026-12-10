# カーソルより前の構文だけを調べ、入力された式や引数を評価せずに固定の候補を返す。
# 補完時は ovault を再実行せず、Vault や秘密ファイルにもアクセスしない。
Register-ArgumentCompleter -Native -CommandName ovault, ovault.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $optionsByScope = @{}
    foreach ($row in ('@OVAULT_OPTIONS@' -split '\r?\n')) {
        $scopeName, $flags = $row -split ':', 2
        $optionsByScope[$scopeName] = $flags -split ' '
    }

    $prefix = [string]$wordToComplete
    $wordStart = $cursorPosition - $prefix.Length
    $scope = 'global'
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

        if (-not $endOfOptions -and $token.StartsWith('-')) {
            if ($token -ceq '--' -and $scope -cne 'command-trash') {
                $endOfOptions = $true
                continue
            }

            $name = '-' + (($token -creplace '^--?', '') -split '=', 2)[0]
            $optionSpecs = $optionsByScope[$scope]
            if ($optionSpecs -ccontains "$name=") {
                $skipValue = -not $token.Contains('=')
            } elseif ($optionSpecs -cnotcontains $name -or $name -cin @('-help', '-bash', '-powershell', '-zsh') -or
                ($name -ceq '-balse' -and $token -cnotmatch '^--?balse=(0|f|F|false|False|FALSE)$')) {
                return
            }
            continue
        }

        if ($scope -ceq 'global') {
            $scope = "command-$token"
        } elseif ($scope -ceq 'command-trash' -and $token -cin @('list', 'restore', 'empty')) {
            $scope = "trash-$token"
        } else {
            return
        }

        if ($optionsByScope.Keys -cnotcontains $scope) {
            return
        }
        $endOfOptions = $false
    }

    if ($skipValue) {
        return
    }

    if (-not $endOfOptions -and $prefix.StartsWith('-')) {
        $candidates = $optionsByScope[$scope]
        # Windows PowerShell 5.1 では --out で補完を呼び出し、選択結果は -output に統一する。
        if ($prefix.StartsWith('--') -and $prefix.Length -gt 2) {
            $prefix = $prefix.Substring(1)
        }
    } elseif ($scope -ceq 'global') {
        $candidates = 'init', 'note', 'add', 'list', 'usage', 'backup', 'restore', 'verify', 'get',
            'rename', 'rm', 'trash', 'passwd', 'config', 'lock', 'balse', 'help', 'version'
    } elseif ($scope -ceq 'command-trash') {
        $candidates = 'list', 'restore', 'empty'
    } else {
        return
    }

    foreach ($candidate in $candidates) {
        $candidate = $candidate.TrimEnd('=')
        if ($candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            [System.Management.Automation.CompletionResult]::new(
                $candidate, $candidate, 'ParameterValue', $candidate
            )
        }
    }
}
