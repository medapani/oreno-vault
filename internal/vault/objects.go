package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	objectMagic = "VAULT-OBJECT\x00\x01"
	chunkSize   = 1024 * 1024
)

type objectCipher struct {
	aead    cipher.AEAD
	header  []byte
	object  string
	counter uint64
}

// contextは本文ヘッダーのnonceに単調増加カウンタを組み合わせ、チャンクごとのnonceとAADを返す。
// 本文ID・順序・平文長を認証して本文の差し替えや並べ替えを検出し、同じ本文内でnonceを再利用しない。
func (c *objectCipher) context(size uint32) ([]byte, []byte) {
	nonce := bytes.Clone(c.header[len(objectMagic):])
	var sequence [8]byte
	binary.BigEndian.PutUint64(sequence[:], c.counter)

	for i := range sequence {
		nonce[len(nonce)-8+i] ^= sequence[i]
	}

	// 本文ID・位置・長さを認証し、差替え・並べ替え・切詰めを検出する。
	ad := append(bytes.Clone(c.header), []byte(c.object)...)
	ad = append(ad, sequence[:]...)
	ad = binary.BigEndian.AppendUint32(ad, size)
	c.counter++
	return nonce, ad
}

// newObjectCipherは本文固有の鍵からAES-GCMを作り、ヘッダー・本文ID・カウンタを保持する。
// ヘッダーの形式や鍵の使い分けは呼び出し側で管理し、1本文につき新しい状態を作る。
func newObjectCipher(key []byte, object string, header []byte) (*objectCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &objectCipher{aead: aead, header: header, object: object}, nil
}

// writeObjectは入力を最大1MiBずつ暗号化し、容量上限を1バイト超える入力も検出する。
// メモはチャンク境界をまたぐUTF-8も検証し、認証付きの空チャンクを終端に追加する。
// 途中失敗時の出力破棄と永続化は呼び出し側が行う。
func writeObject(out io.Writer, in io.Reader, key []byte, object string, limit int64, note bool) (int64, error) {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	header := append([]byte(objectMagic), nonce...)
	crypt, err := newObjectCipher(key, object, header)
	if err != nil {
		return 0, err
	}

	if err := writeAll(out, header); err != nil {
		return 0, err
	}

	limited := io.LimitReader(in, limit+1)
	buffer := make([]byte, chunkSize)
	defer clear(buffer)

	var total int64
	validator := textValidator{}

	for {
		n, readErr := io.ReadFull(limited, buffer)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return total, readErr
		}

		total += int64(n)
		if total > limit {
			return total, errors.New("入力が設定された容量上限を超えています")
		}

		if note {
			if err := validator.check(buffer[:n], readErr != nil); err != nil {
				return total, err
			}
		}

		if n > 0 {
			if err := crypt.writeChunk(out, buffer[:n]); err != nil {
				return total, err
			}
		}

		if readErr != nil {
			break
		}
	}

	// 空の認証済み終端レコードがない本文は、途中で切れたものとして扱う。
	if err := crypt.writeChunk(out, nil); err != nil {
		return total, err
	}

	return total, nil
}

// writeChunkは1チャンクを位置・本文ID・長さに結び付けて認証暗号化し、長さと暗号文を順に書く。
// 空の平文は本文の完結を示す認証付き終端として使う。
func (c *objectCipher) writeChunk(out io.Writer, plain []byte) error {
	length := len(plain)
	if length > chunkSize {
		return errors.New("暗号化する本文のチャンクが上限を超えています")
	}

	nonce, ad := c.context(uint32(length))
	sealed := c.aead.Seal(nil, nonce, plain, ad)
	defer clear(sealed)

	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(length))
	if err := writeAll(out, size[:]); err != nil {
		return err
	}

	return writeAll(out, sealed)
}

// readObjectはチャンクの長さ・位置・認証タグを検証しながら復号し、期待容量・認証済み終端・終端後のEOFまで確認する。
// 後続の異常が判明する前に認証済みの先頭部分は出力されるため、完成品の公開は呼び出し側で最終成功まで待つ。
func readObject(in io.Reader, out io.Writer, key []byte, object string, expected int64) error {
	header := make([]byte, len(objectMagic)+nonceSize)
	if _, err := io.ReadFull(in, header); err != nil {
		return err
	}

	if !bytes.Equal(header[:len(objectMagic)], []byte(objectMagic)) {
		return errors.New("暗号化本文の形式が不正です")
	}

	crypt, err := newObjectCipher(key, object, header)
	if err != nil {
		return err
	}

	buffer := make([]byte, chunkSize+crypt.aead.Overhead())
	defer clear(buffer)

	var total int64

	for {
		var frame [4]byte
		if _, err := io.ReadFull(in, frame[:]); err != nil {
			return fmt.Errorf("暗号化本文の終端がありません: %w", err)
		}

		size := binary.BigEndian.Uint32(frame[:])
		if size > chunkSize || total+int64(size) > expected {
			return errors.New("暗号化本文の長さが不正です")
		}

		if size > 0 && int64(size) != min(int64(chunkSize), expected-total) {
			return errors.New("暗号化本文の分割サイズが不正です")
		}

		sealed := buffer[:int(size)+crypt.aead.Overhead()]
		if _, err := io.ReadFull(in, sealed); err != nil {
			return err
		}

		nonce, ad := crypt.context(size)
		plain, err := crypt.aead.Open(sealed[:0], nonce, sealed, ad)
		if err != nil {
			return errors.New("暗号化本文の改ざんまたは破損を検出しました")
		}

		if size == 0 {
			if total != expected {
				return errors.New("暗号化本文の容量が登録情報と一致しません")
			}

			var extra [1]byte
			if _, err := io.ReadFull(in, extra[:]); err != io.EOF {
				return errors.New("暗号化本文の終端後にデータがあります")
			}

			return nil
		}

		if err := writeAll(out, plain); err != nil {
			clear(plain)
			return err
		}

		total += int64(size)
		clear(plain)
	}
}

// objectFileSizeは平文容量からヘッダー・各チャンクの長さ情報と認証タグ・空の終端を含む保存サイズを計算する。
// 容量検証済みの非負値を渡すことを前提とする。
func objectFileSize(plain int64) int64 {
	chunks := (plain + chunkSize - 1) / chunkSize
	return int64(len(objectMagic)+nonceSize) + plain + (chunks+1)*(4+16)
}

// writeAllは渡されたバイト列をWriterへ書き、エラーなしの短い書き込みもio.ErrShortWriteとして扱う。
func writeAll(out io.Writer, data []byte) error {
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}

	return err
}

type textValidator struct{ pending []byte }

// checkは前回チャンク末尾の未完UTF-8文字を今回分へつなぎ、不正な符号列と最終チャンクの未完文字を拒否する。
// 検査用のコピーは消去し、本文全体を保持しない。
func (v *textValidator) check(data []byte, final bool) error {
	combined := append(bytes.Clone(v.pending), data...)
	clear(v.pending)
	v.pending = nil
	defer clear(combined)

	for len(combined) > 0 {
		if !utf8.FullRune(combined) {
			v.pending = bytes.Clone(combined)
			break
		}

		r, size := utf8.DecodeRune(combined)
		if r == utf8.RuneError && size == 1 {
			return errors.New("メモはUTF-8で入力してください")
		}

		combined = combined[size:]
	}

	if final && len(v.pending) > 0 {
		clear(v.pending)
		return errors.New("メモはUTF-8で入力してください")
	}

	return nil
}
