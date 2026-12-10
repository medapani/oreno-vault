package vault

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"oreno-vault/internal/platformfs"
)

const (
	MaxItemSize   int64 = 10 * GiB
	MaxTotalSize  int64 = TiB
	MaxEntries          = 100000
	dataName            = "ovault.enc"
	lockName            = ".ovault.lock"
	objectsName         = ".ovault-objects"
	maxRecordSize       = 4096
)

var (
	stateBucket      = []byte("state")
	entryBucket      = []byte("entries")
	trashBucket      = []byte("trash")
	stateKey         = []byte("manifest")
	ErrEntryNotFound = errors.New("指定した登録名が見つかりません")
	errInputTooLarge = errors.New("入力が設定された容量上限を超えています")
)

// Entryには検索・表示用情報と本文の参照だけを持ち、本文を一括読込しない。
type Entry struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	Size    int64     `json:"size"`
	Updated time.Time `json:"updated"`
	Object  string    `json:"object"`
	Key     []byte    `json:"key"`
}

type manifest struct {
	Settings    Settings  `json:"settings"`
	RootKey     []byte    `json:"root_key"`
	Count       int       `json:"count"`
	Total       int64     `json:"total"`
	TrashCount  int       `json:"trash_count"`
	TrashTotal  int64     `json:"trash_total"`
	ListVersion int       `json:"list_index_version,omitempty"`
	ListRoots   [2][]byte `json:"list_roots"`
}

// Storeは排他ロック、暗号化索引と、必要な本文だけを読むセッションを保持する。
type Store struct {
	root          *os.Root
	lockFile      *os.File
	db            *bolt.DB
	state         manifest
	wrapping      cipher.AEAD
	salt          []byte
	records       cipher.AEAD
	names         []byte
	resetComplete bool
}

// Openは保存先を必要に応じて作成し、os.Rootで基点を固定して排他ロックを取得する。認証前には本文を読まず、
// 保存先の権限検証やロックに失敗した場合はハンドルを閉じる。
func Open(dir string, create bool) (*Store, error) {
	if create {
		if err := platformfs.MkdirAllPrivate(dir); err != nil {
			return nil, err
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}

	s := &Store{root: root, state: manifest{Settings: DefaultSettings()}}
	if err := s.lock(); err != nil {
		root.Close()
		return nil, err
	}

	return s, nil
}

// lockは保存先のアクセス制限を確認してから固定のロックファイルにOSの排他を取得する。ロックはStoreの寿命中保持し、
// 認証や編集を含む同じVaultへの並行操作を拒否する。
func (s *Store) lock() error {
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()

	if err := platformfs.ValidatePrivateDirectory(dir); err != nil {
		return err
	}

	s.lockFile, err = acquireLock(s.root)
	if err != nil {
		return err
	}

	// balseが削除した旧ロックを待っていた場合、その実体で後続操作を始めない。
	if err := s.validateLockFile(); err != nil {
		s.lockFile.Close()
		s.lockFile = nil
		return err
	}

	return nil
}

// Closeは索引を閉じ、保持中のルート鍵・HMAC鍵のバイト列を消去してからロックと保存先を閉じる。
// 通常はロックファイルを残して別inodeのロックが並立する事故を避ける。
// balseは最後にRemoveResetLockを呼ぶ。暗号器内部の鍵コピーの完全消去は保証しない。
func (s *Store) Close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
		s.db = nil
	}

	clear(s.state.RootKey)
	clear(s.names)
	// ロックファイル自体は残し、索引を閉じてから排他を解放する。
	return errors.Join(err, s.lockFile.Close(), s.root.Close())
}

// Existsは索引ファイルの存在をリンク追跡なしで確認する。存在することと認証可能な正常な索引であることは区別し、
// 内容検証はUnlockで行う。
func (s *Store) Exists() (bool, error) {
	_, err := s.root.Lstat(dataName)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	return err == nil, err
}

// Settingsは現在のセッションが保持する設定を値として返す。未認証時は既定値を保持しているため、
// 保存済み設定の参照にはUnlockの成功が必要になる。
func (s *Store) Settings() Settings { return s.state.Settings }

// Directoryはos.Rootが基点として保持する保存先名を返し、登録元との重複判定などに使う。
func (s *Store) Directory() string { return s.root.Name() }

// openDBは保存先に対して安全なファイルオープンを介してbboltを開く。新規作成は排他的に行い、
// 既存索引では暗黙の作成・空ファイルの初期化を許可せず、権限・種類・リンクの検証をOS別実装へ委ねる。
func (s *Store) openDB(name string, create bool) (*bolt.DB, error) {
	return bolt.Open(name, 0600, &bolt.Options{Timeout: time.Second, OpenFile: func(_ string, flags int, mode os.FileMode) (*os.File, error) {
		if create {
			flags |= os.O_EXCL
		} else {
			flags &^= os.O_CREATE
		}

		f, err := openStorageFile(s.root, name, flags, mode)
		if err != nil {
			return nil, err
		}

		if !create {
			info, err := f.Stat()
			if err != nil || info.Size() == 0 {
				f.Close()
				if err != nil {
					return nil, err
				}

				return nil, errors.New("Vaultの索引が空または破損しています")
			}
		}

		return f, nil
	}})
}

// Initializeは設定とパスワードを検証し、ランダムなルート鍵を含む管理情報を暗号化して一時DBへ保存する。
// 既存索引を置換しないリンク操作で公開し、一時名の削除と親ディレクトリの同期後に認証する。
// 公開後の失敗は初期化済みの場合がある。
func (s *Store) Initialize(settings Settings, password, key []byte) (result error) {
	if err := settings.Validate(); err != nil {
		return err
	}

	if err := settings.ValidatePassword(password); err != nil {
		return err
	}

	exists, err := s.Exists()
	if err != nil {
		return err
	}

	if exists {
		return errors.New("Vaultは初期化済みです")
	}

	state := manifest{Settings: settings, RootKey: make([]byte, KeySize), ListVersion: listIndexVersion}
	rand.Read(state.RootKey)
	defer clear(state.RootKey)

	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(plain)

	sealed, err := encrypt(plain, password, key)
	if err != nil {
		return err
	}

	name := ".ovault-" + randomID() + ".tmp"
	db, err := s.openDB(name, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, removeTemporaryFile(s.root, name)) }()

	err = db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucket(stateBucket)
		if err != nil {
			return err
		}

		for _, name := range [][]byte{entryBucket, trashBucket, nameOrderBucket, updatedOrderBucket} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}

		return bucket.Put(stateKey, sealed)
	})
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}

	if err := s.root.Link(name, dataName); err != nil {
		return err
	}

	if err := s.root.Remove(name); err != nil {
		return fmt.Errorf("初期化済みですが一時ファイルの削除に失敗しました: %w", err)
	}

	if err := s.syncDirectory("."); err != nil {
		return fmt.Errorf("初期化済みですがディレクトリ同期に失敗しました: %w", err)
	}

	return s.Unlock(password, key)
}

// Unlockは管理情報のサイズ・認証・設定・使用量を確認し、検証済みルート鍵から索引の鍵を導出する。
// 失敗時は開いたDBと鍵素材を片付ける。起動時に全登録・全本文を走査する設計ではなく、
// 個々の索引や本文はアクセス時に検証する。追加一覧索引がない場合だけ、本文を読まずに初回構築する。
func (s *Store) Unlock(password, key []byte) error {
	if s.db != nil {
		s.db.Close()
		s.db = nil
	}

	clear(s.state.RootKey)
	clear(s.names)
	db, err := s.openDB(dataName, false)
	if err != nil {
		return err
	}

	var state manifest
	var wrapping cipher.AEAD
	var salt []byte
	err = db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(stateBucket)
		if bucket == nil || tx.Bucket(entryBucket) == nil {
			return errors.New("Vaultの索引が破損しています")
		}

		value := bucket.Get(stateKey)
		if len(value) == 0 || len(value) > maxRecordSize {
			return errors.New("Vaultの設定が不正です")
		}

		plain, aead, contextSalt, err := decryptEnvelope(value, password, key)
		if err != nil {
			return err
		}
		defer clear(plain)

		if err := json.Unmarshal(plain, &state); err != nil {
			return errors.New("Vaultの設定が破損しています")
		}

		if tx.Bucket(trashBucket) == nil && (state.TrashCount != 0 || state.TrashTotal != 0) {
			return errors.New("Vaultのゴミ箱索引がありません")
		}

		if err := state.validate(password); err != nil {
			return err
		}

		if err := validateListLayout(tx, state); err != nil {
			return err
		}

		wrapping, salt = aead, contextSalt
		return nil
	})
	if err != nil {
		db.Close()
		clear(state.RootKey)
		return err
	}

	records, names, err := indexKeys(state.RootKey)
	if err != nil {
		db.Close()
		clear(state.RootKey)
		return err
	}

	s.db, s.state, s.wrapping, s.salt, s.records, s.names = db, state, wrapping, salt, records, names
	if state.ListVersion == 0 {
		if err := s.buildListIndexes(password, key); err != nil {
			if s.db != nil {
				err = errors.Join(err, s.db.Close())
				s.db = nil
			}

			clear(s.state.RootKey)
			clear(s.names)
			return err
		}
	}

	return nil
}

// validateは認証済み管理情報の設定範囲・パスワード要件・件数と容量を検証し、不正な状態をセッションへ採用しない。
func (m manifest) validate(password []byte) error {
	if err := m.Settings.Validate(); err != nil {
		//nolint:staticcheck // ST1005: 日本語文中の一般名詞Vaultの表記を維持する。
		return fmt.Errorf("Vaultの設定が不正です: %w", err)
	}

	if err := m.Settings.ValidatePassword(password); err != nil {
		return err
	}

	if err := m.validateUsage(); err != nil {
		return err
	}

	return m.validateListState()
}

// validateUsageは通常データとゴミ箱の件数・容量を個別に検証してから合算し、上限違反・負数・ゼロ件との不整合を拒否する。
// 加算前の範囲検証で破損値によるオーバーフローを防ぐが、索引全件との一致は逐次走査時に検証する。
func (m manifest) validateUsage() error {
	// 個々の値を先に検証し、破損した管理情報の加算によるオーバーフローを防ぐ。
	if len(m.RootKey) != KeySize || m.Count < 0 || m.Count > m.Settings.MaxEntries ||
		m.TrashCount < 0 || m.TrashCount > m.Settings.MaxEntries ||
		m.Total < 0 || m.Total > m.Settings.MaxTotalSize ||
		m.TrashTotal < 0 || m.TrashTotal > m.Settings.MaxTotalSize ||
		(m.Count == 0 && m.Total != 0) || (m.TrashCount == 0 && m.TrashTotal != 0) {
		return errors.New("Vaultの管理情報が不正です")
	}

	if m.Count+m.TrashCount > m.Settings.MaxEntries || m.Total+m.TrashTotal > m.Settings.MaxTotalSize {
		return errors.New("Vaultの通常データとゴミ箱の合計が設定上限を超えています")
	}

	return nil
}

// digestは秘密の名前索引鍵を使うHMAC-SHA-256で登録名をDBキーへ変換する。生の名前をキーへ露出させず、
// 復号した名前との照合にも使う。
func (s *Store) digest(name string) []byte {
	mac := hmac.New(sha256.New, s.names)
	mac.Write([]byte(name))
	return mac.Sum(nil)
}

// Entryは登録名のHMACで1件だけ検索し、索引値の認証と形式・管理情報との整合を確認する。本文は開かず、
// 返された本文鍵の消去は呼び出し側が行う。
func (s *Store) Entry(name string) (Entry, error) {
	if s.db == nil {
		return Entry{}, errors.New("Vaultの認証が必要です")
	}

	var entry Entry
	err := s.db.View(func(tx *bolt.Tx) error {
		digest := s.digest(name)
		value := tx.Bucket(entryBucket).Get(digest)
		if value == nil {
			return ErrEntryNotFound
		}

		var err error
		entry, err = s.decodeEntry(digest, value)
		return err
	})
	return entry, err
}

// decodeEntryはDBキーをAADとして索引値を認証復号し、名前のHMAC・種類・本文参照・鍵長・容量を検証する。
// 復号用平文と不採用の鍵を消去し、他の名前への暗号文の付け替えを検出する。
func (s *Store) decodeEntry(digest, value []byte) (Entry, error) {
	if len(value) < s.records.NonceSize()+s.records.Overhead() || len(value) > maxRecordSize {
		return Entry{}, errors.New("登録情報のサイズが不正です")
	}

	nonce := value[:s.records.NonceSize()]
	plain, err := s.records.Open(nil, nonce, value[s.records.NonceSize():], digest)
	if err != nil {
		return Entry{}, errors.New("登録情報の改ざんまたは破損を検出しました")
	}
	defer clear(plain)

	var entry Entry
	if err := json.Unmarshal(plain, &entry); err != nil {
		clear(entry.Key)
		return Entry{}, err
	}

	if err := s.validateEntry(entry); err != nil {
		clear(entry.Key)
		return Entry{}, err
	}

	if !hmac.Equal(digest, s.digest(entry.Name)) {
		clear(entry.Key)
		return Entry{}, errors.New("登録情報の名前が一致しません")
	}

	if s.state.Count == 0 || entry.Size > s.state.Total {
		clear(entry.Key)
		return Entry{}, errors.New("登録情報と管理情報の件数・容量が一致しません")
	}

	return entry, nil
}

// encodeEntryは本文鍵を含む登録情報をJSONへ直列化し、登録名のHMACをAADとして新しいnonceで暗号化する。
// 直列化した平文は消去し、DBには暗号文だけを保存する。
func (s *Store) encodeEntry(entry Entry) ([]byte, error) {
	plain, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	nonce := make([]byte, s.records.NonceSize())
	rand.Read(nonce)
	return s.records.Seal(nonce, nonce, plain, s.digest(entry.Name)), nil
}

// ForEachは索引を1件ずつ復号して本文を開かずにコールバックへ渡し、走査完了時に件数・容量の総計を照合する。
// コールバック終了後に本文鍵を消去するため、呼び出し側で保持する場合は独立したコピーが必要になる。
func (s *Store) ForEach(visit func(Entry) error) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	return s.db.View(func(tx *bolt.Tx) error {
		count := 0
		var total int64
		err := tx.Bucket(entryBucket).ForEach(func(k, v []byte) error {
			if v == nil {
				return errors.New("Vaultの索引が不正です")
			}

			entry, err := s.decodeEntry(k, v)
			if err != nil {
				return err
			}
			defer clear(entry.Key)

			count++
			total += entry.Size
			if count > s.state.Count || total > s.state.Total {
				return errors.New("Vaultの件数・容量が一致しません")
			}

			return visit(entry)
		})
		if err != nil {
			return err
		}

		if count != s.state.Count || total != s.state.Total {
			return errors.New("Vaultの件数・容量が一致しません")
		}

		return nil
	})
}

// sealStateは設定・使用量・ルート鍵を直列化し、認証時に保持したAEADとソルトで新しいnonceを使って管理情報を暗号化する。
// 中間の平文は復帰時に消去する。
func (s *Store) sealState(state manifest) ([]byte, error) {
	plain, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	return sealEnvelope(plain, s.wrapping, s.salt), nil
}

// saveEntryは通常索引と使用量を同じDBトランザクションで更新する。本文の永続化が先に済んでいることを前提とし、
// 同期失敗ではコミット済みの可能性を報告して本文の誤削除を避ける。
func (s *Store) saveEntry(entry Entry, previous *Entry) error {
	next := s.state
	next.Total += entry.Size
	if previous == nil {
		next.Count++
	} else {
		next.Total -= previous.Size
	}

	if err := next.validateUsage(); err != nil {
		return err
	}

	encoded, err := s.encodeEntry(entry)
	if err != nil {
		return err
	}

	err = s.db.Update(func(tx *bolt.Tx) error {
		if err := s.addListEntry(tx, &next, entry, previous); err != nil {
			return err
		}

		if err := tx.Bucket(entryBucket).Put(s.digest(entry.Name), encoded); err != nil {
			return err
		}

		sealed, err := s.sealState(next)
		if err != nil {
			return err
		}

		return tx.Bucket(stateBucket).Put(stateKey, sealed)
	})
	if err != nil {
		return fmt.Errorf("登録情報の保存に失敗しました（保存済みの可能性があります）: %w", err)
	}

	s.state = next
	return nil
}

// Putは事前にサイズが分からない入力を、読取中に容量上限を確認しながら登録する。
func (s *Store) Put(name, kind string, in io.Reader, replace bool) error {
	return s.put(name, kind, in, nil, replace)
}

// PutSizedは既知の入力サイズが容量上限を超える場合、本文を読み取る前に登録を拒否する。
// サイズ取得後に入力が増える場合に備え、読取中も実際のバイト数を同じ上限で検証する。
func (s *Store) PutSized(name, kind string, in io.Reader, size int64, replace bool) error {
	return s.put(name, kind, in, &size, replace)
}

// putは名前・種類・重複・ゴミ箱を含む上限を確認し、新しい本文鍵とIDで入力を分割暗号化する。
// 本文とディレクトリの同期後に索引を確定し、置換前の本文は確定後に削除する。
// DB更新結果が不確かな場合は新本文を残すため、異常時に未参照の暗号化本文が残ることがある。
func (s *Store) put(name, kind string, in io.Reader, sizeHint *int64, replace bool) (result error) {
	if err := ValidateName(name); err != nil {
		return err
	}

	if kind != "note" && kind != "file" && kind != "directory" {
		return errors.New("登録する種類が不正です")
	}

	old, err := s.Entry(name)
	var previous *Entry
	if err == nil {
		defer clear(old.Key)

		if !replace {
			return errors.New("同名の登録があります。置き換える場合は--replaceを指定してください")
		}

		previous = &old
	} else if !errors.Is(err, ErrEntryNotFound) {
		return err
	}

	if previous == nil && s.state.Count+s.state.TrashCount >= s.state.Settings.MaxEntries {
		return fmt.Errorf("通常データとゴミ箱の合計登録件数は最大%d件です。trash emptyでゴミ箱を空にできます", s.state.Settings.MaxEntries)
	}

	remaining := s.state.Settings.MaxTotalSize - s.state.Total - s.state.TrashTotal
	if previous != nil {
		remaining += old.Size
	}

	allowed := min(s.state.Settings.MaxItemSize, remaining)
	if sizeHint != nil && *sizeHint > allowed {
		return s.wrapPutError(errInputTooLarge)
	}

	entry := Entry{Name: name, Kind: kind, Updated: time.Now().UTC(), Object: randomID(), Key: make([]byte, KeySize)}
	rand.Read(entry.Key)
	defer clear(entry.Key)

	if err := s.ensureObjects(); err != nil {
		return err
	}

	path := objectPath(entry.Object)
	f, err := openStorageFile(s.root, path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}

	keep := false
	defer func() {
		if !keep {
			result = errors.Join(result, removeTemporaryFile(s.root, path))
		}
	}()

	size, writeErr := writeObject(f, in, entry.Key, entry.Object, allowed, kind == "note")
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return s.wrapPutError(err)
	}

	entry.Size = size
	if err := s.syncDirectory(objectsName); err != nil {
		return err
	}

	// DBの同期エラーは保存済みの可能性があるため、参照先の本文を消さない。
	keep = true
	if err := s.saveEntry(entry, previous); err != nil {
		return err
	}

	if previous != nil {
		if err := s.root.Remove(objectPath(old.Object)); err != nil {
			return fmt.Errorf("保存済みですが置換前の暗号化本文を削除できません: %w", err)
		}

		if err := s.syncDirectory(objectsName); err != nil {
			return fmt.Errorf("保存済みですが置換前本文の削除の同期に失敗しました: %w", err)
		}
	}

	return nil
}

// wrapPutErrorは事前判定と本文保存時のエラーに、設定されている容量上限を添える。
func (s *Store) wrapPutError(err error) error {
	return fmt.Errorf("登録するデータを保存できません（1件上限%dMiB・ゴミ箱を含む合計上限%dMiB）: %w", s.state.Settings.MaxItemSize/MiB, s.state.Settings.MaxTotalSize/MiB, err)
}

// CopyToは暗号化本文の種類・権限・保存サイズを確認し、チャンク認証・容量・終端を検証しながら出力する。
// 受け取った本文鍵は消去する。途中まで出力してから異常を検出する場合があるため、公開や採用は戻り値が成功してから行う。
func (s *Store) CopyTo(entry Entry, out io.Writer) error {
	defer clear(entry.Key)

	if err := s.checkObjects(); err != nil {
		return err
	}

	f, err := openStorageFile(s.root, objectPath(entry.Object), os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	if info.Size() != objectFileSize(entry.Size) {
		return errors.New("暗号化本文のファイルサイズが登録情報と一致しません")
	}

	return readObject(f, out, entry.Key, entry.Object, entry.Size)
}

// ChangeSettingsは記憶時間以外の縮小を拒否し、変更後のパスワード要件を検証して設定を保存する。
// パスワード変更時は通常索引とゴミ箱のルート鍵を更新し、本文は固有鍵のまま保持する。
// 過去のバックアップの認証情報までは更新しない。
func (s *Store) ChangeSettings(settings Settings, password, key []byte) error {
	if s.db == nil {
		return errors.New("Vaultの認証が必要です")
	}

	if err := settings.ValidateExpansion(s.state.Settings); err != nil {
		return err
	}

	if err := settings.ValidatePassword(password); err != nil {
		return err
	}

	matching, err := s.passwordMatches(password, key)
	if err != nil {
		return err
	}

	if !matching {
		return s.rotateIndex(settings, password, key)
	}

	next := s.state
	next.Settings = settings
	plain, err := json.Marshal(next)
	if err != nil {
		return err
	}
	defer clear(plain)

	sealed, err := encrypt(plain, password, key)
	if err != nil {
		return err
	}

	unwrapped, aead, salt, err := decryptEnvelope(sealed, password, key)
	clear(unwrapped)
	if err != nil {
		return err
	}

	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(stateBucket).Put(stateKey, sealed) }); err != nil {
		return fmt.Errorf("設定・パスワードの保存に失敗しました（保存済みの可能性があります）: %w", err)
	}

	s.state, s.wrapping, s.salt = next, aead, salt
	return nil
}

// ensureObjectsは本文用の非公開ディレクトリを必要に応じて作り、既存の場合も種類・権限を検証して親の変更を同期する。
func (s *Store) ensureObjects() error {
	if err := platformfs.MkdirPrivate(s.root, objectsName); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}

	if err := s.checkObjects(); err != nil {
		return err
	}

	return s.syncDirectory(".")
}

// checkObjectsは本文用パスがリンクではないディレクトリであることを確認し、開いたハンドルのアクセス制限を検証する。
// 検証後の同一ユーザーによる競合操作まで排除するものではない。
func (s *Store) checkObjects() error {
	info, err := s.root.Lstat(objectsName)
	if err != nil {
		return err
	}

	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("暗号化本文フォルダはアクセスを制限した通常ディレクトリにしてください")
	}

	file, err := s.root.Open(objectsName)
	if err != nil {
		return err
	}
	defer file.Close()

	return platformfs.ValidatePrivateDirectory(file)
}

// syncDirectoryは保存先を基点に指定ディレクトリを開き、OS別の同期処理を呼ぶ。
// Windowsの実装ではディレクトリエントリの永続化を保証しない。
func (s *Store) syncDirectory(name string) error {
	f, err := s.root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()

	return platformfs.SyncDirectory(f)
}

// randomIDは本文・一時索引の名前に使う128ビットの暗号学的乱数を、32桁の16進文字列として生成する。
func randomID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// validObjectIDは本文IDが32桁の16進文字列であることを検証し、パス区切りや親参照を本文参照へ持ち込ませない。
func validObjectID(id string) bool {
	if len(id) != 32 {
		return false
	}

	_, err := hex.DecodeString(id)
	return err == nil
}

// objectPathは検証済みの本文IDから本文ディレクトリ内の相対パスを作る。IDの検証自体は行わず、
// 生成元または索引復号時の検証を前提とする。
func objectPath(id string) string { return objectsName + "/" + id + ".enc" }

// ValidateNameは名前のUTF-8・1〜200バイトの範囲を検証し、端末表示に影響する制御文字や不可視の書式文字を拒否する。
// 通常の空白や結合文字は許可する。
func ValidateName(name string) error {
	if name == "" || len(name) > 200 || !utf8.ValidString(name) {
		return errors.New("登録名はUTF-8で1〜200バイトにしてください")
	}

	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return errors.New("登録名に制御文字や不可視の書式文字は使用できません")
		}
	}

	return nil
}

// ReadLimitedは上限より1バイト多く読むことで超過を検出し、読み取り失敗・超過時のバッファを消去する。
// 成功時は最大limitバイトをメモリへ保持するため、本文全体のストリーミングには使わない。
func ReadLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		clear(data)
		return nil, err
	}

	if int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("入力が容量上限を超えています")
	}

	return data, nil
}
