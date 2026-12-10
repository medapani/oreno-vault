//go:build darwin || linux

package authcache

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// configureChildは補助プロセスを別セッションにして呼び出し元の端末から切り離す。親の終了や端末操作に依存せず、
// キャッシュ自身の期限まで動作させる。
func configureChild(cmd *exec.Cmd) {
	// 呼び出し元の端末から切り離し、端末を閉じても期限まで保持する。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// restrictCrashReportingはRLIMIT_COREのソフト・ハード上限をゼロにし、通常のコアファイルへのパスワード流出を抑制する。
// デバッガや管理者によるメモリ取得、スワップや既存コピーの完全消去まで保証するものではない。
func restrictCrashReporting() error {
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}

// ensureDirectoryはキャッシュディレクトリを0700で作成し、
// 既存の場合もリンク・所有者・アクセス権を検証して安全でない保存先を流用しない。
func ensureDirectory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}

	return validateDirectory(path)
}

// validateDirectoryはキャッシュ保存先が自分所有で、他ユーザーの権限を持たないディレクトリか確認する。
func validateDirectory(path string) error {
	return validatePath(path, os.ModeDir)
}

// validateSocketは接続先が自分所有で、他ユーザーの権限を持たないUnixソケットか確認する。
func validateSocket(path string) error {
	return validatePath(path, os.ModeSocket)
}

// validatePathはLstatでリンクを追跡せず種別・実効UIDとの所有者一致・他ユーザー向け権限の不在を確認する。
// パス名を事前検証する方式であり、同一ユーザーの競合操作を排除する保証はない。
func validatePath(path string, kind os.FileMode) error {
	// #nosec G703 -- 接続先の種別・所有者・権限を検証するためにメタデータだけを読み、内容の取得や変更は行わない。
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Type() != kind || info.Mode().Perm()&0077 != 0 || int64(stat.Uid) != int64(os.Geteuid()) {
		return errors.New("認証キャッシュの保存先の種類・所有者・権限が不正です")
	}

	return nil
}

// endpointUnavailableは接続先の不存在または待受不在だけを、キャッシュが存在しない状態として分類する。
// 権限違反など他のエラーは隠さない。
func endpointUnavailable(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED)
}
