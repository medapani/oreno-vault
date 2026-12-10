package vault

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// TestChunkedObjectIntegrityは複数チャンクの復号と保存サイズを確認し、ヘッダー・タグ・長さ・本文IDの改ざん、終端欠落、
// 追記、チャンク順序変更を拒否することを検証する。
func TestChunkedObjectIntegrity(t *testing.T) {
	key := bytes.Repeat([]byte{42}, KeySize)
	id := "0123456789abcdef0123456789abcdef"
	data := bytes.Repeat([]byte("a"), chunkSize-1)
	data = append(data, []byte("界")...)
	data = append(data, bytes.Repeat([]byte("z"), chunkSize+17)...)
	var encrypted bytes.Buffer
	size, err := writeObject(&encrypted, bytes.NewReader(data), key, id, MaxItemSize, true)
	if err != nil || size != int64(len(data)) {
		t.Fatal(err, size)
	}

	if int64(encrypted.Len()) != objectFileSize(size) {
		t.Fatal("暗号化本文のサイズ計算が一致しません")
	}

	var recovered bytes.Buffer
	if err := readObject(bytes.NewReader(encrypted.Bytes()), &recovered, key, id, size); err != nil || !bytes.Equal(data, recovered.Bytes()) {
		t.Fatal("分割復号に失敗しました", err)
	}

	original := encrypted.Bytes()
	header := len(objectMagic) + nonceSize
	record := 4 + chunkSize + 16

	for _, kind := range []string{"tag", "header", "missing_end", "trailing", "reorder", "frame_size", "wrong_id"} {
		t.Run(kind, func(t *testing.T) {
			changed := bytes.Clone(original)
			object := id

			switch kind {
			case "tag":
				changed[header+4+20] ^= 1
			case "header":
				changed[len(objectMagic)] ^= 1
			case "missing_end":
				changed = changed[:len(changed)-20]
			case "trailing":
				changed = append(changed, 1)
			case "reorder":
				first := bytes.Clone(changed[header : header+record])
				copy(changed[header:header+record], changed[header+record:header+2*record])
				copy(changed[header+record:header+2*record], first)
			case "frame_size":
				binary.BigEndian.PutUint32(changed[header:header+4], 0xffffffff)
			case "wrong_id":
				object = "1123456789abcdef0123456789abcdef"
			}

			if err := readObject(bytes.NewReader(changed), io.Discard, key, object, size); err == nil {
				t.Fatal("改ざん・切詰めを拒否しませんでした")
			}
		})
	}
}

type generatedInput struct {
	remaining int64
	maxRead   int
	reads     int
}

// Readは指定された総容量までゼロデータを逐次生成し、要求された最大読込サイズと回数を記録する。
// 大きなテスト入力自体を一括確保しない。
func (r *generatedInput) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}

	r.reads++
	r.maxRead = max(r.maxRead, len(p))
	n := int(min(int64(len(p)), r.remaining))
	clear(p[:n])
	r.remaining -= int64(n)
	return n, nil
}

type boundedOutput struct {
	maxWrite int
	bytes    int64
}

// Writeは出力内容を保持せず総バイト数と最大書込サイズを記録し、ストリーミングの分割単位を検証できるようにする。
func (w *boundedOutput) Write(p []byte) (int, error) {
	w.maxWrite = max(w.maxWrite, len(p))
	w.bytes += int64(len(p))
	return len(p), nil
}

// TestStreamingDoesNotBufferWholeBodyは大きな生成入力を保持しない出力へ暗号化し、
// 一括I/Oではなく上限付きチャンクで処理されることを確認する。
func TestStreamingDoesNotBufferWholeBody(t *testing.T) {
	// 入力全体を実体化せず生成し、出力も保持せずに分割I/Oを検証する。
	const size = 32 * MiB
	source := &generatedInput{remaining: size}
	sink := &boundedOutput{}
	written, err := writeObject(sink, source, bytes.Repeat([]byte{1}, KeySize), "0123456789abcdef0123456789abcdef", MaxItemSize, false)
	if err != nil || written != size {
		t.Fatal(err, written)
	}

	if source.reads < 32 || source.maxRead > chunkSize || sink.maxWrite > chunkSize+16 {
		t.Fatalf("一括I/Oを検出しました: input=%d,output=%d", source.maxRead, sink.maxWrite)
	}

	if sink.bytes != objectFileSize(size) {
		t.Fatal("出力サイズが一致しません")
	}
}

// TestStreamCapacityAndUTF8Boundariesはチャンク境界をまたぐUTF-8の検証と設定容量の境界を確認し、
// 不正な符号列や1バイト超過を受理しないことを検証する。
func TestStreamCapacityAndUTF8Boundaries(t *testing.T) {
	key := bytes.Repeat([]byte{1}, KeySize)
	id := "0123456789abcdef0123456789abcdef"

	for _, data := range [][]byte{{0xff}, append(bytes.Repeat([]byte("a"), chunkSize-1), 0xe3), {0xe3, 0x81}} {
		if _, err := writeObject(io.Discard, bytes.NewReader(data), key, id, MaxItemSize, true); err == nil {
			t.Fatal("不正なUTF-8を受け付けました")
		}
	}

	if _, err := writeObject(io.Discard, &generatedInput{remaining: MiB + 1}, key, id, MiB, false); err == nil {
		t.Fatal("ストリーミング入力の容量超過を受け付けました")
	}

	var encrypted bytes.Buffer
	if _, err := writeObject(&encrypted, bytes.NewReader(nil), key, id, 0, true); err != nil {
		t.Fatal(err)
	}

	if err := readObject(bytes.NewReader(encrypted.Bytes()), io.Discard, key, id, 0); err != nil {
		t.Fatal(err)
	}
}

// TestWriteChunkRejectsOversizeは上限を超えるチャンクを暗号化前に拒否し、出力やnonce用カウンタを変更しないことを検証する。
func TestWriteChunkRejectsOversize(t *testing.T) {
	header := append([]byte(objectMagic), make([]byte, nonceSize)...)
	crypt, err := newObjectCipher(bytes.Repeat([]byte{42}, KeySize), "0123456789abcdef0123456789abcdef", header)
	if err != nil {
		t.Fatal(err)
	}
	crypt.counter = 7

	var out bytes.Buffer
	if err := crypt.writeChunk(&out, make([]byte, chunkSize+1)); err == nil {
		t.Fatal("上限超過のチャンクを受け付けました")
	}

	if out.Len() != 0 || crypt.counter != 7 {
		t.Fatal("拒否したチャンクで出力またはカウンタが変わりました", out.Len(), crypt.counter)
	}
}
