# 共通オプションと値を読み飛ばし、コマンドとその引数の補完へ振り分ける。
# 候補は固定で、タブ入力時に Vault や秘密ファイルへアクセスしない。
_ovault() {
  local -a context state state_descr line subcommands
  local -A opt_args

  subcommands=(
    'init:Vaultを初期化'
    'note:メモを作成・編集'
    'add:ファイル・ディレクトリを登録'
    'list:登録一覧を表示'
    'usage:使用量を表示'
    'backup:暗号化バックアップを作成'
    'restore:バックアップから復元'
    'verify:Vaultを検査'
    'get:登録を取り出す'
    'rename:登録名を変更'
    'rm:ゴミ箱へ移動'
    'trash:ゴミ箱を操作'
    'passwd:マスターパスワードを変更'
    'config:設定を表示・変更'
    'lock:認証キャッシュを消去'
    'balse:Vaultと鍵の削除を確認'
    'help:ヘルプを表示'
    'version:バージョンを表示'
  )
  # ! を付けた従来の表記は、入力済みのオプションとして認識し、候補には加えない。
  _arguments -S -A '-*' \
    '*-dir=[保存フォルダ]:パス:' '!*--dir=:パス:' \
    '*-key-file=[キーファイル]:パス:' '!*--key-file=:パス:' \
    '*-password-file=[パスワードファイル]:パス:' '!*--password-file=:パス:' \
    '*-new-password-file=[新パスワードファイル]:パス:' '!*--new-password-file=:パス:' \
    '*-no-cache[認証キャッシュを使わない]' '!*--no-cache' \
    '(- :)-balse[Vaultと鍵の削除を確認]' '!(- :)--balse' \
    '(- :)-help[ヘルプを表示]' '!(- :)-h' '!(- :)--help' \
    '(- :)-zsh[zsh用の補完スクリプトを出力]' '!(- :)--zsh' \
    '(- :)-bash[Bash用の補完スクリプトを出力]' '!(- :)--bash' \
    '(- :)-powershell[PowerShell用の補完スクリプトを出力]' '!(- :)--powershell' \
    '1:コマンド:->command' \
    '*::コマンドの引数:->arguments'

  case $state in
    command) _describe 'コマンド' subcommands ;;
    arguments)
      # _arguments が共通オプション終端を words に残す場合は、コマンドを先頭に戻す。
      if [[ $words[1] == -- ]]; then
        shift words
        (( CURRENT-- ))
      fi

      if [[ $words[1] == trash ]]; then
        _ovault_zsh_trash
      else
        _ovault_zsh_options "command-$words[1]"
      fi
      ;;
  esac
}

# trash の操作名を補完し、選択済みの場合はその操作のオプションを使う。
_ovault_zsh_trash() {
  local -a context state state_descr line trash_actions
  local -A opt_args
  trash_actions=(
    'list:ゴミ箱の一覧を表示'
    'restore:ゴミ箱から復元'
    'empty:ゴミ箱を完全削除'
  )

  _arguments -A '-*' \
    '(- :)-help[ヘルプを表示]' '!(- :)-h' '!(- :)--help' \
    '1:操作:->action' \
    '*::操作の引数:->arguments'

  case $state in
    action) _describe 'ゴミ箱の操作' trash_actions ;;
    arguments) _ovault_zsh_options "trash-$words[1]" ;;
  esac
}

# CLIのフラグ定義から作られた行を _arguments の仕様へ変換し、位置引数の前だけで補完する。
_ovault_zsh_options() {
  local scope flags flag
  local -a specs

  while IFS=: read -r scope flags; do
    [[ $scope == "$1" ]] || continue
    for flag in ${(s: :)flags}; do
      case $flag in
        -help) specs+=('(- :)-help[ヘルプを表示]' '!(- :)-h' '!(- :)--help') ;;
        *=)
          flag=${flag%=}
          specs+=("*$flag=:値: " "!*-$flag=:値: ")
          ;;
        *) specs+=("*$flag" "!*-$flag") ;;
      esac
    done

    _arguments -S -A '-*' "${specs[@]}"
    return
  done <<<'@OVAULT_OPTIONS@'
}

# 既存の補完設定を使い、未初期化なら安全でない補完ディレクトリを除いて初期化する。
if (( ! $+functions[compdef] )); then
  autoload -Uz compinit
  compinit -i -D || return
fi

compdef _ovault ovault
