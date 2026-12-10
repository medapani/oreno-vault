package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"oreno-vault/internal/vault"
)

type initOptions struct {
	defaults          bool
	totalMiB          int
	itemMiB           int
	maxEntries        int
	minPasswordLength int
	cacheMinutes      int
}

type configOptions struct {
	values initOptions
	fields map[string]bool
	show   bool
}

// bindSettingsFlagsは初期化と設定変更に共通のフラグを既定値付きで登録し、容量の入力単位をMiBにそろえる。
func bindSettingsFlags(flags *flag.FlagSet, o *initOptions) {
	defaults := vault.DefaultSettings()
	flags.IntVar(&o.totalMiB, "max-total-mib", int(defaults.MaxTotalSize/vault.MiB), "合計容量（MiB）")
	flags.IntVar(&o.itemMiB, "max-item-mib", int(defaults.MaxItemSize/vault.MiB), "1件の容量（MiB）")
	flags.IntVar(&o.maxEntries, "max-entries", defaults.MaxEntries, "最大登録件数")
	flags.IntVar(&o.minPasswordLength, "min-password-length", defaults.MinPasswordLength, "パスワードの最小文字数")
	flags.IntVar(&o.cacheMinutes, "cache-minutes", defaults.CacheMinutes, "パスワード記憶時間（分、0で無効）")
}

// settingsはMiB入力の範囲を確認してバイト数へ変換し、容量関係・件数・パスワード要件・記憶時間をまとめて検証する。
func (o initOptions) settings() (vault.Settings, error) {
	if o.totalMiB < 1 || int64(o.totalMiB) > vault.MaxTotalSize/vault.MiB {
		return vault.Settings{}, errors.New("合計容量は1〜1048576MiB（最大1TiB）で指定してください")
	}

	if o.itemMiB < 1 || int64(o.itemMiB) > vault.MaxItemSize/vault.MiB {
		return vault.Settings{}, errors.New("1件の容量は1〜10240MiB（最大10GiB）で指定してください")
	}

	settings := vault.Settings{MaxTotalSize: int64(o.totalMiB) * vault.MiB, MaxItemSize: int64(o.itemMiB) * vault.MiB, MaxEntries: o.maxEntries, MinPasswordLength: o.minPasswordLength, CacheMinutes: o.cacheMinutes}
	return settings, settings.Validate()
}

// initializationSettingsはフラグ由来の設定を検証し、既定値指定やパスワードファイル利用時以外は端末ウィザードへ渡す。
// 自動実行で意図しない端末待ちを発生させない。
func initializationSettings(opts options, cmd command) (vault.Settings, error) {
	settings, err := cmd.init.settings()
	if err != nil {
		return vault.Settings{}, err
	}

	if cmd.init.defaults || opts.passwordFile != "" {
		return settings, nil
	}

	return terminalSettingsWizard(opts, settings, false)
}

// terminalSettingsWizardは標準入力とは別の端末へ保存先と鍵パスを表示し、設定値と実行確認を読み取る。
// 端末を開けなければ自動実行用の指定を案内し、暗黙に設定を確定しない。
func terminalSettingsWizard(opts options, settings vault.Settings, expansion bool) (vault.Settings, error) {
	tty, err := openTerminal()
	if err != nil {
		return vault.Settings{}, errors.New("設定ウィザード用の端末を開けません。自動実行では設定オプションと--password-fileを指定してください")
	}
	defer tty.Close()

	if _, err := fmt.Fprintf(tty, "Vault 設定（Enterで現在値）\n保存先: %q\nキーファイル: %q\n", opts.dir, opts.keyFile); err != nil {
		return vault.Settings{}, err
	}

	return runSettingsWizard(tty, tty, settings, expansion)
}

// runInitWizardは初期化用の最小値と既定値を使って設定ウィザードを実行する。
func runInitWizard(in io.Reader, out io.Writer, settings vault.Settings) (vault.Settings, error) {
	return runSettingsWizard(in, out, settings, false)
}

// runSettingsWizardは合計・1件容量の関係を案内し、件数・パスワード要件・記憶時間を順に問い合わせる。
// 変更時は拡張制約を入力範囲にも適用し、全項目の検証と最終確認が完了した設定だけを返す。
func runSettingsWizard(in io.Reader, out io.Writer, settings vault.Settings, expansion bool) (vault.Settings, error) {
	totalMin, itemMin, countMin, passwordMin := 1, 1, 1, vault.MinPasswordChars
	if expansion {
		totalMin = int(settings.MaxTotalSize / vault.MiB)
		itemMin = int(settings.MaxItemSize / vault.MiB)
		countMin = settings.MaxEntries
		passwordMin = settings.MinPasswordLength
	}

	// 合計容量を選ぶ前に、1件の容量との関係とMiB換算を伝える。
	if _, err := fmt.Fprintln(out, "1件の容量は合計容量以下です。1件を10GiBにする場合、合計容量は10240MiB以上を指定してください。"); err != nil {
		return vault.Settings{}, err
	}

	total, err := askNumber(in, out, "合計容量（MiB、最大1TiB）", int(settings.MaxTotalSize/vault.MiB), totalMin, int(vault.MaxTotalSize/vault.MiB))
	if err != nil {
		return vault.Settings{}, err
	}

	itemMaximum := min(int(vault.MaxItemSize/vault.MiB), total)
	itemLabel := "1件の容量（MiB、上限10GiB = 10240MiB）"
	if int64(total)*vault.MiB < vault.MaxItemSize {
		itemLabel = fmt.Sprintf("1件の容量（MiB、合計容量により上限%dMiB）", total)
	}

	item, err := askNumber(in, out, itemLabel, min(int(settings.MaxItemSize/vault.MiB), total), itemMin, itemMaximum)
	if err != nil {
		return vault.Settings{}, err
	}

	count, err := askNumber(in, out, "最大登録件数", settings.MaxEntries, countMin, vault.MaxEntries)
	if err != nil {
		return vault.Settings{}, err
	}

	minimum, err := askNumber(in, out, "パスワードの最小文字数", settings.MinPasswordLength, passwordMin, vault.MaxPasswordMinChars)
	if err != nil {
		return vault.Settings{}, err
	}

	cache, err := askNumber(in, out, "パスワードの記憶時間（分、0で無効）", settings.CacheMinutes, 0, vault.MaxCacheMinutes)
	if err != nil {
		return vault.Settings{}, err
	}

	selected := initOptions{totalMiB: total, itemMiB: item, maxEntries: count, minPasswordLength: minimum, cacheMinutes: cache}
	next, err := selected.settings()
	if err != nil {
		return vault.Settings{}, err
	}

	if expansion {
		if err := next.ValidateExpansion(settings); err != nil {
			return vault.Settings{}, err
		}
	}

	if err := printSettings(out, next); err != nil {
		return vault.Settings{}, err
	}

	action := "初期化"
	if expansion {
		action = "変更"
	}

	if err := confirmSettings(in, out, action); err != nil {
		return vault.Settings{}, err
	}

	return next, nil
}

// printSettingsは容量をMiBへ換算し、件数・パスワード最小文字数・記憶時間とともに現在の設定を表示する。
// パスワードや鍵そのものは表示しない。
func printSettings(out io.Writer, s vault.Settings) error {
	_, err := fmt.Fprintf(out, "設定: 合計%dMiB / 1件%dMiB / 最大%d件 / パスワード%d文字以上 / 記憶%d分\n", s.MaxTotalSize/vault.MiB, s.MaxItemSize/vault.MiB, s.MaxEntries, s.MinPasswordLength, s.CacheMinutes)
	return err
}

// askNumberは現在値と許容範囲を表示し、空入力なら現在値、不正入力なら再入力を促す。
// 入力終了や書き込み失敗は中止として伝える。
func askNumber(in io.Reader, out io.Writer, label string, fallback, minimum, maximum int) (int, error) {
	for {
		if _, err := fmt.Fprintf(out, "%s [%d]（%d〜%d）: ", label, fallback, minimum, maximum); err != nil {
			return 0, err
		}

		line, err := readWizardLine(in)
		if err != nil {
			return 0, err
		}

		if line == "" {
			return fallback, nil
		}

		value, err := strconv.Atoi(line)
		if err == nil && value >= minimum && value <= maximum {
			return value, nil
		}

		if _, err := fmt.Fprintf(out, "%sは%d〜%dの整数で入力してください。\n", label, minimum, maximum); err != nil {
			return 0, err
		}
	}
}

// confirmSettingsは設定の初期化・変更への確認を繰り返し、空入力とyes系を承認、no系を中止として扱う。
// 全削除の厳密なyes確認とは用途を分ける。
func confirmSettings(in io.Reader, out io.Writer, action string) error {
	for {
		if _, err := fmt.Fprintf(out, "この設定で%sしますか？ [Y/n]: ", action); err != nil {
			return err
		}

		line, err := readWizardLine(in)
		if err != nil {
			return err
		}

		switch strings.ToLower(line) {
		case "", "y", "yes":
			return nil
		case "n", "no":
			return fmt.Errorf("%sを中止しました", action)
		}
	}
}

// readWizardLineは1バイトずつ最大128バイトの設定行を読み、改行より先のパスワード入力を取り込まない。
// EOFや過大入力は失敗とし、設定が途中のまま鍵を生成するのを防ぐ。
func readWizardLine(in io.Reader) (string, error) {
	var line []byte
	var next [1]byte

	// パスワードを先読みせず、設定の行だけを上限付きで読む。
	for len(line) <= 128 {
		if _, err := io.ReadFull(in, next[:]); err != nil {
			return "", fmt.Errorf("設定の入力を完了できませんでした: %w", err)
		}

		if next[0] == '\n' {
			return strings.TrimSpace(string(line)), nil
		}

		line = append(line, next[0])
	}

	return "", errors.New("設定の入力は1行128バイト以内にしてください")
}
