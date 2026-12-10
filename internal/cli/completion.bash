# スコープに対応する固定オプションを、呼び出し元の option_specs に設定する。
_ovault_bash_options() {
  local scope flags
  option_specs=
  while IFS=: read -r scope flags; do
    if [[ $scope == "$1" ]]; then
      option_specs=" $flags "
      return
    fi
  done <<<'@OVAULT_OPTIONS@'
}

# コマンドまたは位置引数の手前までを消費する。入力は評価せず、フラグ定義で値を取る場合だけ次の語を飛ばす。
_ovault_bash_skip_options() {
  local word name value
  option_end=0
  while (( i < COMP_CWORD )); do
    word=${COMP_WORDS[i]}
    case $word in
      --)
        i=$((i + 1))
        option_end=1
        return
        ;;
      -*) ;;
      *) return ;;
    esac

    name=${word#-}
    name=${name#-}
    name=${name%%=*}
    if [[ $option_specs != *" -$name "* && $option_specs != *" -$name= "* && $name != h ]]; then
      return 1
    fi

    if [[ $name == balse ]]; then
      value=${word#*=}
      if [[ ${COMP_WORDS[i+1]-} == = ]]; then
        value=${COMP_WORDS[i+2]-}
      fi
      case $value in
        0|f|F|false|False|FALSE) ;;
        *) return 1 ;;
      esac
    fi

    if [[ $word == *=* ]]; then
      i=$((i + 1))
    elif [[ ${COMP_WORDS[i+1]-} == = ]]; then
      # COMP_WORDBREAKS の設定によっては、等号が独立した語に分かれる。
      i=$((i + 3))
    elif [[ $option_specs == *" -$name= "* ]]; then
      i=$((i + 2))
    else
      case $name in
        h|help|bash|powershell|zsh) return 1 ;;
      esac
      i=$((i + 1))
    fi
  done
}

# カーソル位置に対応する固定候補を返す。Vault や秘密ファイルへはアクセスしない。
_ovault_bash_complete() {
  local i=1 scope=global option_specs option_end candidate prefix=$2
  local -a candidates
  COMPREPLY=()

  _ovault_bash_options "$scope"
  _ovault_bash_skip_options || return
  if (( i < COMP_CWORD )); then
    scope=command-${COMP_WORDS[i]}
    i=$((i + 1))
    if [[ $scope == command-trash ]] && (( i < COMP_CWORD )); then
      scope=trash-${COMP_WORDS[i]}
      i=$((i + 1))
    fi

    _ovault_bash_options "$scope"
    [[ -n $option_specs ]] || return
    _ovault_bash_skip_options || return
  fi

  (( i == COMP_CWORD )) || return
  if [[ $2 == -* ]] && (( ! option_end )); then
    IFS=' ' read -r -a candidates <<< "$option_specs"
    if [[ $prefix == --?* ]]; then
      prefix=${prefix#-}
    fi
  elif [[ $scope == global ]]; then
    candidates=(init note add list usage backup restore verify get rename rm trash passwd config lock balse help version)
  elif [[ $scope == command-trash ]] && (( ! option_end )); then
    candidates=(list restore empty)
  else
    return
  fi

  for candidate in "${candidates[@]}"; do
    candidate=${candidate%=}
    if [[ $candidate == "$prefix"* ]]; then
      COMPREPLY+=("$candidate")
    fi
  done
}

complete -o bashdefault -o default -F _ovault_bash_complete ovault ovault.exe
