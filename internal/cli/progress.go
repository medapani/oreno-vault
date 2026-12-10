package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rivo/uniseg"
	"golang.org/x/term"
)

const (
	transferBarWidth    = 16
	transferUpdateDelay = 120 * time.Millisecond
	unknownTransferSize = -1
)

// isTransferTerminalは実ファイルの端末ハンドルだけを進捗表示に使い、リダイレクトやテスト用バッファを汚さない。
func isTransferTerminal(out io.Writer) bool {
	file, ok := out.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

// transferProgressは処理したバイト数を保持し、操作の成功後にだけ完了を表示する。
// 総量が分からないディレクトリの登録では、事前にツリーを走査せず処理済みのtarサイズを示す。
type transferProgress struct {
	out       io.Writer
	label     string
	total     int64
	bytes     int64
	last      time.Time
	lineWidth int
	step      int
}

// trackTransferは端末にだけ進捗を表示する。表示の失敗は保存・復号の成否に影響させない。
func trackTransfer(out io.Writer, label string, total int64, run func(*transferProgress) error) error {
	if !isTransferTerminal(out) {
		return run(nil)
	}

	p := &transferProgress{out: out, label: label, total: total}
	return p.run(run)
}

// runは処理中の表示を開始し、同期・認証・公開を含む操作の結果が確定してから行を閉じる。
func (p *transferProgress) run(run func(*transferProgress) error) error {
	p.render("", false)
	err := run(p)
	if err != nil {
		p.render("エラー", true)
		return err
	}

	p.render("完了", true)
	return nil
}

// advanceは読み書きが報告した実バイト数で進捗を進め、端末への書き込み頻度を制限する。
func (p *transferProgress) advance(n int) {
	if n <= 0 {
		return
	}

	previous := p.bytes
	p.bytes += int64(n)
	reachedTotal := p.total > 0 && previous < p.total && p.bytes >= p.total
	if reachedTotal || time.Since(p.last) >= transferUpdateDelay {
		p.render("", false)
	}
}

// renderは固定幅のバーを同じ行に描く。総量に達しても認証や保存が終了するまでは完了表示にしない。
func (p *transferProgress) render(status string, final bool) {
	p.last = time.Now()
	percent := 0
	if status == "完了" {
		percent = 100
	} else if p.total > 0 {
		percent = int(100 * float64(min(p.bytes, p.total)) / float64(p.total))
		percent = min(percent, 99)
	}

	filled := percent * transferBarWidth / 100
	bar := strings.Repeat("=", filled) + strings.Repeat("-", transferBarWidth-filled)
	amount := formatSize(p.bytes)
	if p.total >= 0 {
		amount = fmt.Sprintf("%3d%% %s/%s", percent, amount, formatSize(p.total))
		if status == "" && p.total > 0 && p.bytes >= p.total {
			status = "確定中"
		}
	} else if status == "" {
		position := p.step % transferBarWidth
		bar = strings.Repeat("-", position) + ">" + strings.Repeat("-", transferBarWidth-position-1)
		p.step++
	}

	line := fmt.Sprintf("%s [%s] %s", p.label, bar, amount)
	if status != "" {
		line += " " + status
	}

	width := uniseg.StringWidth(line)
	padding := strings.Repeat(" ", max(0, p.lineWidth-width))
	suffix := ""
	if final {
		suffix = "\n"
	}
	_, _ = fmt.Fprintf(p.out, "\r%s%s%s", line, padding, suffix)
	p.lineWidth = width
}

type transferReader struct {
	io.Reader
	progress *transferProgress
}

// Readは元の読取結果をそのまま返し、エラーと一緒に返ったバイト数も反映する。
func (r transferReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.progress.advance(n)
	return n, err
}

type transferWriter struct {
	io.Writer
	progress *transferProgress
}

// Writeは実際に書き込まれたバイト数だけを反映し、短い書込やエラーを変換しない。
func (w transferWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.progress.advance(n)
	return n, err
}

// readerは表示を省略する場合に元のReaderをそのまま使う。
func (p *transferProgress) reader(in io.Reader) io.Reader {
	if p == nil {
		return in
	}
	return transferReader{Reader: in, progress: p}
}

// writerは表示を省略する場合に元のWriterをそのまま使う。
func (p *transferProgress) writer(out io.Writer) io.Writer {
	if p == nil {
		return out
	}
	return transferWriter{Writer: out, progress: p}
}
