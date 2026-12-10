//go:build darwin || linux

package authcache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// cacheDirectoryはUnixソケットのパス長を抑えるため、実効UIDごとの固定ディレクトリを/tmp配下に返す。
// 存在するだけでは信用せず、利用時に所有者・権限・種別を確認する。
func cacheDirectory() string {
	// Unixソケットのパス長制限を避け、利用前に所有者と0700権限を検証する。
	return filepath.Join("/tmp", fmt.Sprintf("ovault-auth-%d", os.Geteuid()))
}

// newEndpointはVault識別子からユーザー専用キャッシュディレクトリ内のソケット名を構成する。
func newEndpoint(id string) (string, error) {
	return filepath.Join(cacheDirectory(), id+".sock"), nil
}

// validHelperEndpointは補助プロセスの待受先がユーザー専用ディレクトリ直下の.sock名か確認し、
// 任意の場所への待受を拒否する。識別子自体の形式はここでは検証しない。
func validHelperEndpoint(path string) error {
	if filepath.Dir(path) != cacheDirectory() || filepath.Ext(path) != ".sock" {
		return errors.New("認証キャッシュのソケット保存先が不正です")
	}

	return nil
}

// dialEndpointは親ディレクトリとソケットの種別・所有者・権限を検証してから期限付きで接続する。秘密を返す接続先として、
// 別ユーザーが用意したパスや公開ソケットを使わない。
func dialEndpoint(path string) (net.Conn, error) {
	if err := validateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}

	if err := validateSocket(path); err != nil {
		return nil, err
	}

	dialer := net.Dialer{Timeout: ioTimeout}
	return dialer.DialContext(context.Background(), "unix", path)
}

// listenEndpointは非公開ディレクトリを検証してUnixソケットを作り、0600へ制限して待受する。
// 作成後の権限設定に失敗した場合は待受を閉じる。
func listenEndpoint(path string) (net.Listener, error) {
	if err := validateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}

	// 検証済みの親を基点にソケット名だけを指定し、権限変更をその配下へ限定する。
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		listener.Close()
		return nil, err
	}
	defer root.Close()

	if err := root.Chmod(filepath.Base(path), 0600); err != nil {
		listener.Close()
		return nil, err
	}

	return listener, nil
}

// prepareEndpointは保存先の安全性を確認し、既存の補助プロセスへ消去を要求する。異常終了でソケットだけ残った場合は、
// 検証済みのソケットに限って除去して再起動できるようにする。
func prepareEndpoint(c *Client) error {
	if err := ensureDirectory(filepath.Dir(c.path)); err != nil {
		return err
	}

	if err := c.Forget(); err != nil {
		return err
	}

	// 異常終了でソケットだけ残っている場合に限り、検証済みのファイルを除去する。
	if err := validateSocket(c.path); err == nil {
		return os.Remove(c.path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return nil
}

// forgetAllCachesは現在の実効UID専用ディレクトリを対象に、このユーザーの認証キャッシュを消去する。
func forgetAllCaches() error { return forgetAll(cacheDirectory()) }

// forgetAllは検証済みの非公開ディレクトリから.sock名だけを選び、それぞれ接続先を検証して消去要求を送る。
// 保存先が存在しなければ成功とし、個別失敗はまとめて返す。
func forgetAll(dir string) error {
	if err := validateDirectory(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}

		return err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	var result error

	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".sock" {
			continue
		}

		client := &Client{path: filepath.Join(dir, entry.Name())}
		result = errors.Join(result, client.Forget())
	}

	return result
}
