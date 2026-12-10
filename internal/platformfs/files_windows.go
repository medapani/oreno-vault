//go:build windows

// Package platformfsは、秘密情報の作成権限とディレクトリ同期のOS差を扱う。
package platformfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateDescriptorは継承を無効にし、
// 利用者・SYSTEM・Administratorsだけへ完全アクセスを許可するセキュリティ記述子を作る。
// Windowsの管理主体によるアクセスは保護対象外とする。
func privateDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}

	sid := user.User.Sid.String()
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")")
}

// ValidateACLは開いたハンドルの所有者とDACLを検証する。秘密の対象は利用者所有と信頼主体だけへの許可を要求し、
// 展開先の親では信頼主体以外の書き込み・削除・権限変更を拒否する。未対応の許可形式も安全側で拒否する。
func ValidateACL(file *os.File, private bool) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}

	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	if owner == nil || (private && !owner.Equals(user.User.Sid)) || (!private && !trusted(owner)) {
		return errors.New("秘密情報の所有者または展開先の所有者が不正です")
	}

	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}

	if acl == nil {
		return errors.New("アクセス制限のないACLは使用できません")
	}

	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}

		// 継承専用ACEは親自身には適用されず、秘密の子は独立したDACLで作成する。
		if !private && ace.Header.AceFlags&0x08 != 0 {
			continue
		}

		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}

		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("未対応のアクセス許可ACLがあるため操作を中止しました")
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// 親では読み取り許可を認めるが、名前差し替えや権限変更につながる許可を拒否する。
		const writeMask = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | 0x0040 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
		if !trusted(sid) && (private && ace.Mask != 0 || !private && uint32(ace.Mask)&writeMask != 0) {
			return errors.New("他のユーザーにアクセスを許可するACLがあります。秘密情報のACLを利用者・SYSTEM・Administratorsだけに制限してください")
		}
	}

	return nil
}

// ValidatePrivateDirectoryはハンドルの実体が再解析ポイントではないディレクトリか確認し、
// 秘密情報向けの所有者・ACL条件も検証する。
func ValidatePrivateDirectory(file *os.File) error {
	if err := validateType(file, true, false); err != nil {
		return err
	}

	return ValidateACL(file, true)
}

// validateTypeはハンドルの種別と属性を調べ、ディスク上の期待する種類だけを許可する。
// 再解析ポイントや特殊デバイスを拒否し、必要に応じてハードリンク数が1であることも確認する。
func validateType(file *os.File, directory, singleLink bool) error {
	h := windows.Handle(file.Fd())
	kind, err := windows.GetFileType(h)
	if err != nil {
		return err
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}

	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if kind != windows.FILE_TYPE_DISK || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDir != directory || singleLink && info.NumberOfLinks != 1 {
		return errors.New("リンク・再解析ポイント・特殊ファイルは使用できません")
	}

	return nil
}

// OpenRootFileは保持済み親ハンドルを基点に再解析ポイントをたどらず通常ファイルを開く。
// 秘密情報の場合は単一リンク・利用者所有・非公開ACLも検証し、不適合なハンドルを返さない。
func OpenRootFile(root *os.Root, name string, flags int, private bool) (*os.File, error) {
	file, err := openRelative(root, name, flags, false, private, 0)
	if err != nil {
		return nil, err
	}

	if err := validateType(file, false, private); err != nil {
		file.Close()
		return nil, err
	}

	if private {
		if err := ValidateACL(file, true); err != nil {
			file.Close()
			return nil, err
		}
	}

	return file, nil
}

// openRelativeはローカル相対パスだけを受理し、NtCreateFileの親ハンドルとOBJ_DONT_REPARSEでパス解決を制限する。
// 新規の秘密情報には専用ACLを設定し、未検証ファイルを破壊するO_TRUNCは拒否する。
// 取得後の種別・ACL検証は呼び出し側が行う。
func openRelative(root *os.Root, name string, flags int, directory, private bool, extraAccess uint32) (*os.File, error) {
	if !filepath.IsLocal(name) || strings.ContainsAny(name, ":") {
		return nil, errors.New("不正な相対パスです")
	}

	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()

	objectName, err := windows.NewNTUnicodeString(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}

	attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	if private && flags&os.O_CREATE != 0 {
		attributes.SecurityDescriptor, err = privateDescriptor()
		if err != nil {
			return nil, err
		}
	}

	access := uint32(windows.GENERIC_READ|windows.SYNCHRONIZE|windows.READ_CONTROL) | extraAccess
	if flags&(os.O_WRONLY|os.O_RDWR) != 0 {
		access |= windows.GENERIC_WRITE
	}

	disposition := uint32(windows.FILE_OPEN)
	if flags&os.O_CREATE != 0 {
		disposition = windows.FILE_OPEN_IF
		if flags&os.O_EXCL != 0 {
			disposition = windows.FILE_CREATE
		}
	}

	// 切り詰めはACL検証後に呼び出し側が行う。未検証ファイルを破壊しない。
	if flags&os.O_TRUNC != 0 {
		return nil, errors.New("未検証ファイルの切り詰めはできません")
	}

	options := uint32(windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}

	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition, options, 0, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: dosError(err)}
	}

	return os.NewFile(uintptr(handle), name), nil
}

// dosErrorはNTSTATUSを通常のWindowsエラー番号へ変換し、os.IsNotExistなどで作成・不存在を判定できるようにする。
func dosError(err error) error {
	var status windows.NTStatus
	if errors.As(err, &status) {
		return status.Errno()
	}

	return err
}

// CreatePrivateは出力先の親を固定し、秘密情報向けACLの通常ファイルを排他的に新規作成する。
// 既存のファイルやリンクを上書きしない。
func CreatePrivate(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()

	return OpenRootFile(root, filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, true)
}

// MkdirPrivateは保持済みの親を基点に、継承なしの秘密情報向けACLで新しいディレクトリを排他的に作る。
func MkdirPrivate(root *os.Root, name string) error {
	file, err := openRelative(root, name, os.O_CREATE|os.O_EXCL, true, true, 0)
	if err != nil {
		return err
	}

	return file.Close()
}

// MkdirAllPrivateは不足する親ディレクトリを再帰作成し、新規分へ秘密情報向けACLを設定する。既存パスのACLは変更せず、
// 保存先としての安全性は利用時に検証する。
func MkdirAllPrivate(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}

	if _, err := os.Stat(absolute); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	parent := filepath.Dir(absolute)
	if parent == absolute {
		return fmt.Errorf("保存先を作成できません: %s", path)
	}

	if err := MkdirAllPrivate(parent); err != nil {
		return err
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()

	err = MkdirPrivate(root, filepath.Base(absolute))
	if errors.Is(err, os.ErrExist) {
		return nil
	}

	return err
}

// SyncDirectoryはWindowsではディレクトリハンドルの同期を行わず成功を返す。通常ファイルのSyncは別途実施するが、
// 名前の作成・削除・置換の永続化まで保証する処理ではない。
func SyncDirectory(_ *os.File) error { return nil }

// RenameDirectoryExclusiveは保持済み親ハンドルを基点に、置換を許可しないNtSetInformationFileで展開先を公開する。
// 出力名を単一のローカル名へ制限し、直前に同名ディレクトリが作られても上書きしない。
func RenameDirectoryExclusive(root *os.Root, source, destination string) error {
	if !filepath.IsLocal(destination) || filepath.Base(destination) != destination || strings.Contains(destination, ":") {
		return errors.New("不正な展開先名です")
	}

	sourceFile, err := openRelative(root, source, os.O_RDONLY, true, false, windows.DELETE)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()

	name, err := windows.UTF16FromString(destination)
	if err != nil {
		return err
	}

	name = name[:len(name)-1]
	// NTのUnicode名の上限内に制限し、後続のバッファ長と32ビットAPI引数の桁あふれを防ぐ。
	if len(name) > 32767 {
		return errors.New("展開先の名前が長すぎます")
	}

	// FILE_RENAME_INFORMATIONはアーキテクチャごとにRootDirectoryのアラインメントが異なる。
	type renameInfo struct {
		Replace uint32
		Root    windows.Handle
		Length  uint32
		Name    [1]uint16
	}
	const offset = int(unsafe.Offsetof(renameInfo{}.Name))
	buffer := make([]byte, offset+len(name)*2)
	info := (*renameInfo)(unsafe.Pointer(&buffer[0]))
	info.Root = windows.Handle(parent.Fd())
	nameBytes := len(name) * 2
	if nameBytes > 65534 {
		return errors.New("展開先の名前が長すぎます")
	}

	info.Length = uint32(nameBytes)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[offset])), len(name)), name)
	bufferBytes := len(buffer)
	if bufferBytes > 65534+offset {
		return errors.New("展開先の名前が長すぎます")
	}

	var status windows.IO_STATUS_BLOCK
	return dosError(windows.NtSetInformationFile(windows.Handle(sourceFile.Fd()), &status, &buffer[0], uint32(bufferBytes), windows.FileRenameInformation))
}

// RestoreDirectoryModeはWindowsで意味を持たないUnixディレクトリ権限の復元を省略する。
func RestoreDirectoryMode(_ *os.File, _ os.FileMode) error { return nil }
