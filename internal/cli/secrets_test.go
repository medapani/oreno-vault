package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestLoadKeySizeは32バイトちょうどの鍵だけを読み込み、短い鍵・長い鍵を長さの明確なエラーで拒否することを検証する。
func TestLoadKeySize(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{name: "empty", size: 0},
		{name: "short", size: 31},
		{name: "valid", size: 32},
		{name: "long", size: 33},
		{name: "large", size: 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(privateTestDir(t), "key")
			data := bytes.Repeat([]byte{42}, tc.size)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}

			key, err := loadKey(path)
			if tc.size == 32 {
				if err != nil || !bytes.Equal(key, data) {
					t.Fatalf("32バイトの鍵を読み込めませんでした: %v", err)
				}

				return
			}

			if err == nil || err.Error() != "キーファイルは32バイトである必要があります" {
				t.Fatalf("鍵長のエラーが返りませんでした: %v", err)
			}

			if key != nil {
				t.Fatal("不正な長さの鍵が返されました")
			}
		})
	}
}
