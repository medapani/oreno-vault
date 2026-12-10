//go:build windows

package authcache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"unsafe"

	winio "github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const pipeDirectory = `\\.\pipe\`

// currentUserSIDは現在のプロセストークンから利用者SIDの独立したコピーを取得し、パイプ名と所有者検証に使う。
func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}

	return user.User.Sid.Copy()
}

// pipePrefixは利用者SIDのハッシュから専用の名前付きパイプ接頭辞を作り、
// 別ユーザーのキャッシュを列挙・消去対象から分ける。名前の一致だけを接続先の認証として扱わない。
func pipePrefix() (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}

	hash := sha256.Sum256([]byte(sid.String()))
	return "ovault-auth-v1-" + hex.EncodeToString(hash[:16]) + "-", nil
}

// newEndpointは利用者専用の接頭辞とVault識別子を組み合わせてローカル名前付きパイプ名を作る。
func newEndpoint(id string) (string, error) {
	prefix, err := pipePrefix()
	if err != nil {
		return "", err
	}

	return pipeDirectory + prefix + id, nil
}

// validHelperEndpointはローカルパイプ名が現在の利用者専用の接頭辞と32桁の16進IDで構成されるかを検証し、
// 任意の待受先や別ユーザーの名前空間を拒否する。
func validHelperEndpoint(path string) error {
	prefix, err := pipePrefix()
	if err != nil {
		return err
	}

	base := pipeDirectory + prefix
	if !strings.HasPrefix(path, base) {
		return errors.New("認証キャッシュのパイプ名が不正です")
	}

	id := strings.TrimPrefix(path, base)
	decoded, err := hex.DecodeString(id)
	if err != nil || len(id) != 32 || len(decoded) != 16 {
		return errors.New("認証キャッシュの識別子が不正です")
	}

	return nil
}

// dialEndpointはパイプ名を検証して期限付きで接続し、接続済みハンドルのACL・所有者・サーバーの実行ユーザーを検証する。
// 検証が完了するまで取得・消去要求を送らず、失敗時は接続を閉じる。
func dialEndpoint(path string) (net.Conn, error) {
	if err := validHelperEndpoint(path); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	defer cancel()

	// Anonymousレベルの接続により、偽のサーバーによる利用者の偽装も許可しない。
	conn, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		return nil, err
	}

	if err := validatePipeServer(conn); err != nil {
		conn.Close()
		return nil, err
	}

	return conn, nil
}

// listenEndpointは利用者だけを許可する継承なしACLで名前付きパイプを作る。
// go-winioのローカル待受と同名パイプの先取り拒否を使い、別ユーザーやリモートからの接続を制限する。
func listenEndpoint(path string) (net.Listener, error) {
	if err := validHelperEndpoint(path); err != nil {
		return nil, err
	}

	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}

	// go-winioは同名パイプの先取りとリモート接続を拒否する。ACLも継承せず明示する。
	return winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: "O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")",
		InputBufferSize:    2048,
		OutputBufferSize:   2048,
	})
}

// prepareEndpointは同じ利用者・Vaultの既存キャッシュへ消去要求を送り、新しい待受を作る前に古い保持情報を破棄する。
func prepareEndpoint(c *Client) error { return c.Forget() }

// validatePipeServerは接続済みパイプのハンドルから所有者とACLを取得し、サーバーPIDのトークンも利用者SIDと照合する。
// パイプ名だけの偽装を信用しないが、同じユーザー権限の別プログラムまでは識別しない。
func validatePipeServer(conn net.Conn) error {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("名前付きパイプのハンドルを取得できません")
	}

	handle := windows.Handle(fd.Fd())
	sid, err := currentUserSID()
	if err != nil {
		return err
	}

	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}

	if err := validatePipeACL(sd, sid); err != nil {
		return err
	}

	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(handle, &pid); err != nil {
		return err
	}

	return validateProcessUser(pid, sid)
}

// validatePipeACLはパイプ所有者が現在の利用者か、DACLが存在するか、他ユーザーへの有効な許可がないかを検証する。
// 未対応ACEは安全側で拒否し、拒否ACEはアクセス許可を増やさないものとして扱う。
func validatePipeACL(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}

	if owner == nil || !owner.Equals(sid) {
		return errors.New("認証キャッシュのパイプ所有者が利用者と一致しません")
	}

	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}

	if acl == nil {
		return errors.New("認証キャッシュのパイプにアクセス制限がありません")
	}

	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}

		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}

		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("認証キャッシュのパイプACLが未対応の形式です")
		}

		allowed := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask != 0 && !allowed.Equals(sid) {
			return errors.New("認証キャッシュのパイプが他のユーザーにも公開されています")
		}
	}

	return nil
}

// validateProcessUserは接続先PIDのプロセストークンを取得し、実行ユーザーが期待するSIDと一致するか確認する。
// 実行ファイルの署名や内容を認証する処理ではない。
func validateProcessUser(pid uint32, sid *windows.SID) (result error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, windows.CloseHandle(process)) }()

	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}

	if !user.User.Sid.Equals(sid) {
		return errors.New("認証キャッシュのサーバーが別のユーザーで実行されています")
	}

	return nil
}

// endpointUnavailableは不存在・切断・破損パイプのエラーをキャッシュ不在として分類し、
// ACL検証失敗などは通常のエラーとして残す。
func endpointUnavailable(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) || errors.Is(err, windows.ERROR_BROKEN_PIPE)
}

// forgetAllCachesは利用者専用の接頭辞に一致する全パイプを対象に、接続先を検証して消去を要求する。
func forgetAllCaches() error { return forgetAllMatching(func(string) bool { return true }) }

// forgetAllMatchingは利用者専用のパイプを逐次列挙し、識別子と追加条件に一致する接続先へ消去要求を送る。
// 追加条件はテストで生成したパイプだけに対象を絞り、実利用中のキャッシュを巻き込まないためにも使う。
func forgetAllMatching(matches func(string) bool) error {
	prefix, err := pipePrefix()
	if err != nil {
		return err
	}

	pattern, err := windows.UTF16PtrFromString(pipeDirectory + "*")
	if err != nil {
		return err
	}

	var data windows.Win32finddata
	handle, err := windows.FindFirstFile(pattern, &data)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}

	if err != nil {
		return err
	}
	defer windows.FindClose(handle)

	var result error

	for {
		name := windows.UTF16ToString(data.FileName[:])
		if strings.HasPrefix(name, prefix) {
			path := pipeDirectory + name
			if validHelperEndpoint(path) == nil && matches(path) {
				client := &Client{path: path}
				result = errors.Join(result, client.Forget())
			}
		}

		err := windows.FindNextFile(handle, &data)
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return result
		}

		if err != nil {
			return errors.Join(result, err)
		}
	}
}
