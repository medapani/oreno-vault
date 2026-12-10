package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/argon2"
)

const (
	// 管理情報の識別子と版番号を鍵導出前に検証する。
	// KDF設定は形式ごとに固定し、保存データから処理コストを指定させない。
	magic     = "OVAULT-MANIFEST\x00\x01"
	saltSize  = 16
	nonceSize = 12
	KeySize   = 32
)

// ValidatePasswordは既定の設定でUTF-8・最小文字数・最大バイト数を検証する。
// 保存済みVault固有の要件を確認する場合はSettings.ValidatePasswordを使う。
func ValidatePassword(password []byte) error {
	return DefaultSettings().ValidatePassword(password)
}

// deriveAEADはパスワードをArgon2id（64MiB、3回、並列度4）で処理し、
// 独立した32バイトのキーファイルと合わせてHKDF-SHA-256からAES-256-GCM鍵を導出する。両方の秘密を復号に必要とし、
// 中間バイト列は復帰時に消去するが、暗号実装内部やランタイムのコピーまで消去する保証はない。
func deriveAEAD(password, keyFile, salt []byte) (cipher.AEAD, error) {
	if len(keyFile) != KeySize {
		return nil, errors.New("キーファイルは32バイトである必要があります")
	}

	// RFC 9106の第二推奨設定。パスワード単独の検証情報は保存しない。
	passwordKey := argon2.IDKey(password, salt, 3, 64*1024, 4, KeySize)
	defer clear(passwordKey)

	// 独立した乱数鍵とパスワード由来鍵の両方を復号に必要とする。
	combined := append(bytes.Clone(passwordKey), keyFile...)
	defer clear(combined)

	key, err := hkdf.Key(sha256.New, combined, salt, "ovault/v1/manifest", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

// encryptは毎回新しいランダムソルトで暗号鍵を導出し、平文を認証付きの保存形式へ変換する。
// 同じ秘密・平文でも暗号文を固定せず、ソルトは秘密として扱わない。
func encrypt(plain, password, keyFile []byte) ([]byte, error) {
	salt := make([]byte, saltSize)
	rand.Read(salt)
	aead, err := deriveAEAD(password, keyFile, salt)
	if err != nil {
		return nil, err
	}

	return sealEnvelope(plain, aead, salt), nil
}

// decryptは保存形式の認証と復号を行い、平文だけを返す。復号後の平文を使い終えたら呼び出し側が消去する。
func decrypt(data, password, keyFile []byte) ([]byte, error) {
	plain, _, _, err := decryptEnvelope(data, password, keyFile)
	return plain, err
}

// sealEnvelopeはランダムnonceを生成し、形式識別子・ソルト・nonceを含むヘッダーもAADとして認証して暗号化する。
// 本文だけでなく鍵導出に使う公開情報の変更も検出する。
func sealEnvelope(plain []byte, aead cipher.AEAD, salt []byte) []byte {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	header := append([]byte(magic), salt...)
	header = append(header, nonce...)
	return aead.Seal(header, nonce, plain, header)
}

// decryptEnvelopeは長さと形式を確認して鍵を導出し、ヘッダーをAADとして認証に成功した場合だけ平文・AEAD・ソルトを返す。
// 秘密の誤りと暗号文の破損は同じ利用者向けエラーで報告する。
func decryptEnvelope(data, password, keyFile []byte) ([]byte, cipher.AEAD, []byte, error) {
	headerSize := len(magic) + saltSize + nonceSize
	if len(data) < headerSize+16 || !bytes.Equal(data[:len(magic)], []byte(magic)) {
		return nil, nil, nil, errors.New("未対応の形式または破損したVaultです")
	}

	salt := data[len(magic) : len(magic)+saltSize]
	nonce := data[len(magic)+saltSize : headerSize]
	aead, err := deriveAEAD(password, keyFile, salt)
	if err != nil {
		return nil, nil, nil, err
	}

	plain, err := aead.Open(nil, nonce, data[headerSize:], data[:headerSize])
	if err != nil {
		return nil, nil, nil, errors.New("復号できません。パスワード・キーファイルが違うか、データが破損しています")
	}

	return plain, aead, bytes.Clone(salt), nil
}

// indexKeysはランダムなルート鍵から、索引値のAES-GCM鍵と登録名のHMAC鍵を別のHKDF情報で分離して導出する。
// 用途ごとに異なる鍵を使い、本文固有の暗号鍵とは独立させる。
func indexKeys(root []byte) (cipher.AEAD, []byte, error) {
	key, err := hkdf.Key(sha256.New, root, nil, "ovault/v1/index", KeySize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	names, err := hkdf.Key(sha256.New, root, nil, "ovault/v1/names", KeySize)
	return aead, names, err
}
