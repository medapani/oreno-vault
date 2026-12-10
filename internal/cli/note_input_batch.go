package cli

import (
	"time"

	"github.com/gdamore/tcell/v2"
)

const (
	noteInputBatchKeys = 4096
	noteInputBatchTime = 8 * time.Millisecond
)

// noteInputBatchScreenは貼り付けを1文字ずつ報告するWindowsの連続入力を、上限付きの文字列入力へまとめる。
// OSクリップボードにはアクセスせず、端末から届いた文字だけを既存のPasteHandlerによる検証へ渡す。
// pendingとpastingはtviewの入力取得goroutineだけが操作し、画面描画や保存処理とは共有しない。
type noteInputBatchScreen struct {
	tcell.Screen
	initErr error
	pending []tcell.Event
	pasting bool
}

// Initは画面の初期化結果を保持し、Initの戻り値を無視するtview.SetScreenの呼び出し元でも失敗を検出可能にする。
func (s *noteInputBatchScreen) Init() error {
	s.initErr = s.Screen.Init()
	return s.initErr
}

// noteBatchKeyは文字または通常のタブだけを連結対象とし、保存・中止・移動などの操作は対象にしない。
// Enterも既存の改行処理へ戻し、CRLF本文の改行形式を変えない。
func noteBatchKey(event tcell.Event) bool {
	key, ok := event.(*tcell.EventKey)
	if !ok || key.Modifiers() & ^tcell.ModShift != 0 {
		return false
	}

	return key.Key() == tcell.KeyRune || key.Key() == tcell.KeyTab && key.Modifiers() == tcell.ModNone
}

// PollEventは短時間に続く文字を既存の貼り付けイベントで囲み、本文更新・上限検証・再描画をまとめる。
// 4096キーまたは8msで区切り、操作キーは順序を維持して次に返す。単独の入力と本来の貼り付けイベントは維持する。
func (s *noteInputBatchScreen) PollEvent() tcell.Event {
	if len(s.pending) != 0 {
		return s.takePending()
	}

	first := s.Screen.PollEvent()
	if s.pasting || !noteBatchKey(first) {
		return s.trackPaste(first)
	}

	events := make([]tcell.Event, 0, 64)
	events = append(events, first)
	deadline := time.Now().Add(noteInputBatchTime)
	var next tcell.Event
	for len(events) < noteInputBatchKeys && time.Now().Before(deadline) {
		if !s.Screen.HasPendingEvent() {
			// ネイティブ側の小さいイベントキューを補充する猶予だけを与え、入力待ちを無制限に延長しない。
			time.Sleep(time.Millisecond)
			if !s.Screen.HasPendingEvent() {
				break
			}
		}

		next = s.Screen.PollEvent()
		if !noteBatchKey(next) {
			break
		}

		events = append(events, next)
		next = nil
	}

	if len(events) == 1 {
		if next != nil {
			s.pending = append(s.pending, next)
		}

		return first
	}

	s.pending = make([]tcell.Event, 0, len(events)+3)
	s.pending = append(s.pending, tcell.NewEventPaste(true))
	s.pending = append(s.pending, events...)
	s.pending = append(s.pending, tcell.NewEventPaste(false))
	if next != nil {
		s.pending = append(s.pending, next)
	}

	return s.takePending()
}

// takePendingは次のイベントを取り出し、処理済みの文字への参照を速やかに外す。
// 文字列・ライブラリ内部のコピーを含む秘密の完全消去は保証しない。
func (s *noteInputBatchScreen) takePending() tcell.Event {
	event := s.pending[0]
	s.pending[0] = nil
	s.pending = s.pending[1:]
	if len(s.pending) == 0 {
		s.pending = nil
	}

	return s.trackPaste(event)
}

// trackPasteは本来の貼り付け区間を記録し、すでに囲まれた入力へ貼り付け開始・終了を重ねない。
func (s *noteInputBatchScreen) trackPaste(event tcell.Event) tcell.Event {
	if paste, ok := event.(*tcell.EventPaste); ok {
		s.pasting = paste.Start()
	}

	return event
}

// HasPendingEventは合成イベントが未処理の場合も即時取得可能として報告する。
func (s *noteInputBatchScreen) HasPendingEvent() bool {
	return len(s.pending) != 0 || s.Screen.HasPendingEvent()
}
