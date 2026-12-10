//go:build !darwin && !linux && !windows

package authcache

import (
	"errors"
	"net"
	"os/exec"
)

// configureChildは未対応OSでは子プロセス設定を変更しない。キャッシュ自体はSupportedで無効化される。
func configureChild(*exec.Cmd) {}

// unsupportedは安全な認証キャッシュを提供していないOSであることを示すエラーを返す。
func unsupported() error {
	return errors.New("このOSでは認証キャッシュは未対応です")
}

// restrictCrashReportingは未対応OSでは秘密を保持する前に失敗し、保護を省略して動作を続けない。
func restrictCrashReporting() error { return unsupported() }

// ensureDirectoryは未対応OSではキャッシュ用ディレクトリを作らずエラーを返す。
func ensureDirectory(string) error { return unsupported() }

// validateDirectoryは未対応OSではディレクトリの安全性を保証せず、利用を拒否する。
func validateDirectory(string) error { return unsupported() }

// validateSocketは未対応OSではソケットの安全性を保証せず、利用を拒否する。
func validateSocket(string) error { return unsupported() }

// endpointUnavailableは未対応OSでは接続エラーをキャッシュ不在として扱わず、失敗を隠さない。
func endpointUnavailable(error) bool { return false }

// newEndpointは未対応OSではキャッシュ識別子を接続先へ変換せずエラーを返す。
func newEndpoint(string) (string, error) { return "", unsupported() }

// validHelperEndpointは未対応OSでは補助プロセスの待受先を許可しない。
func validHelperEndpoint(string) error { return unsupported() }

// dialEndpointは未対応OSでは安全でない代替接続を行わずエラーを返す。
func dialEndpoint(string) (net.Conn, error) { return nil, unsupported() }

// listenEndpointは未対応OSではキャッシュの待受を始めずエラーを返す。
func listenEndpoint(string) (net.Listener, error) { return nil, unsupported() }

// prepareEndpointは未対応OSではキャッシュの起動準備を行わずエラーを返す。
func prepareEndpoint(*Client) error { return unsupported() }

// forgetAllCachesは未対応OSでは消去対象のキャッシュがないため、何もせず成功を返す。
func forgetAllCaches() error { return nil }
