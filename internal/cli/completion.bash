# カーソルより前の共通オプションと値を読み飛ばし、コマンドと trash の操作名を補完する。
# 補完時は入力を再評価せず、固定の候補だけを返す。Vault や秘密ファイルへはアクセスしない。
_ovault_bash_complete() {
  local i=1 candidate
  local -a candidates

  COMPREPLY=()
  while (( i < COMP_CWORD )); do
    case ${COMP_WORDS[i]} in
      --)
        i=$((i + 1))
        break
        ;;
      -dir|--dir|-key-file|--key-file|-password-file|--password-file|-new-password-file|--new-password-file)
        # Bash は COMP_WORDBREAKS の設定により、代入形式の等号を独立した語にする。
        if [[ ${COMP_WORDS[i+1]-} == = ]]; then
          i=$((i + 1))
        fi
        i=$((i + 2))
        ;;
      -no-cache|--no-cache)
        if [[ ${COMP_WORDS[i+1]-} == = ]]; then
          i=$((i + 2))
        fi
        i=$((i + 1))
        ;;
      -dir=*|--dir=*|-key-file=*|--key-file=*|-password-file=*|--password-file=*|\
      -new-password-file=*|--new-password-file=*|-no-cache=*|--no-cache=*)
        i=$((i + 1))
        ;;
      -*) return ;;
      *) break ;;
    esac
  done

  if (( i == COMP_CWORD )); then
    candidates=(init note add list usage backup restore verify get rename rm trash passwd config lock balse help version)
  elif (( i + 1 == COMP_CWORD )) && [[ ${COMP_WORDS[i]} == trash ]]; then
    candidates=(list restore empty)
  else
    return
  fi

  for candidate in "${candidates[@]}"; do
    if [[ $candidate == "$2"* ]]; then
      COMPREPLY+=("$candidate")
    fi
  done
}

complete -o bashdefault -o default -F _ovault_bash_complete ovault ovault.exe
