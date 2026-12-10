# 共通オプションと値を読み飛ばし、コマンドと trash の操作名を補完する。
# 候補は固定で、タブ入力時に Vault や秘密ファイルへアクセスしない。
_ovault() {
  local -a context state state_descr line subcommands trash_actions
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
  trash_actions=(
    'list:ゴミ箱の一覧を表示'
    'restore:ゴミ箱から復元'
    'empty:ゴミ箱を完全削除'
  )

  _arguments -S -A '-*' \
    '*'{-dir,--dir}'=[保存フォルダ]:パス:' \
    '*'{-key-file,--key-file}'=[キーファイル]:パス:' \
    '*'{-password-file,--password-file}'=[パスワードファイル]:パス:' \
    '*'{-new-password-file,--new-password-file}'=[新パスワードファイル]:パス:' \
    '*'{-no-cache,--no-cache}'[認証キャッシュを使わない]' \
    '(- :)'{-balse,--balse}'[Vaultと鍵の削除を確認]' \
    '(- :)'{-h,-help,--help}'[ヘルプを表示]' \
    '(- :)--zsh[zsh用の補完スクリプトを出力]' \
    '1:コマンド:->command' \
    '2:引数:->action'

  case $state in
    command) _describe 'コマンド' subcommands ;;
    action) [[ $line[1] == trash ]] && _describe 'ゴミ箱の操作' trash_actions ;;
  esac
}

# 既存の補完設定を使い、未初期化なら安全でない補完ディレクトリを除いて初期化する。
if (( ! $+functions[compdef] )); then
  autoload -Uz compinit
  compinit -i -D || return
fi

compdef _ovault ovault
