// Package portal_api_keys keeps the portal keys of the integration API (ADR-0009)
// and the sessions a portal ended before their time. Both are lists in the
// key-value store of schild.db: a group of gateways shares them entry by
// entry like every runtime setting, so a key made, changed or revoked on
// one node holds on every node. A key is stored as its SHA-256 with the
// signing key of its sessions; the key itself is shown once and never kept.
package portal_api_keys

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Keys of the store.
const (
	StoreKey      = "integration_portal_keys_v1"
	endedStoreKey = "integration_sessions_ended_v1"
)

// maxEnded bounds the list of sessions ended early. A session lives an hour
// at most, so the list holds the ends of one hour.
const maxEnded = 4096

const timeFormat = "2006-01-02T15:04:05Z"

// errTooManyKeys: the gateway keeps contract.MaxKeys keys.
var errTooManyKeys = fmt.Errorf("this gateway keeps at most %d portal keys: remove revoked and expired ones with `schild portal prune`", contract.MaxKeys)

// ErrEndedFull: more sessions were ended in an hour than the list holds.
var ErrEndedFull = errors.New("too many sessions ended early within an hour")

// Key is a portal key as schild.db holds it.
type Key struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
	// SignKey signs the sessions of this key (base64, 32 bytes).
	SignKey string `json:"sign_key"`
	Label   string `json:"label"`
	// AllWebsites: the key holds for every website of the gateway, also
	// those added later. Otherwise Websites names them.
	AllWebsites bool     `json:"all_websites,omitempty"`
	Websites    []string `json:"websites,omitempty"`
	// Allow are the rights of every website of the key that has none of
	// its own.
	Allow []string `json:"allow"`
	// PerWebsite are the rights of one website in place of Allow, fewer or
	// more.
	PerWebsite map[string][]string `json:"per_website,omitempty"`
	Created    string              `json:"created"`
	Expires    string              `json:"expires"`
	Revoked    string              `json:"revoked,omitempty"`
}

// Store reads and writes the keys. It reads the row of the store on every
// call and parses it only when it changed: a key revoked by a command on
// the host or by another node is refused from the next call on.
type Store struct {
	store *store.Store

	mu       sync.Mutex
	raw      []byte
	keys     []Key
	endedRaw []byte
	ended    map[string]int64
}

// endedSession is a session a portal ended before its time.
type endedSession struct {
	ID    string `json:"id"`
	Until int64  `json:"until"`
}

func NewStore(st *store.Store) *Store { return &Store{store: st} }

func (k *Key) Active(now time.Time) bool {
	return k.Revoked == "" && now.Before(ParseTime(k.Expires))
}

// State is active, revoked or expired.
func (k *Key) State(now time.Time) string {
	switch {
	case k.Revoked != "":
		return "revoked"
	case !now.Before(ParseTime(k.Expires)):
		return "expired"
	}
	return "active"
}

func (k *Key) Covers(website string) bool {
	return k.AllWebsites || slices.Contains(k.Websites, website)
}

// Rights are the capabilities of one website of the key: its own, or the
// default. Nil for a website the key does not hold for.
func (k *Key) Rights(website string) []string {
	if !k.Covers(website) {
		return nil
	}
	if own, ok := k.PerWebsite[website]; ok {
		return own
	}
	return k.Allow
}

// SigningKey returns the key that signs sessions.
func (k *Key) SigningKey() []byte {
	b, _ := base64.StdEncoding.DecodeString(k.SignKey)
	return b
}

// Public is what an audit entry and a listing record of a key: never its
// hash or signing key.
func (k *Key) Public() map[string]any {
	m := map[string]any{"label": k.Label, "allow": k.Allow, "expires": k.Expires}
	if k.AllWebsites {
		m["all_websites"] = true
	} else {
		m["websites"] = k.Websites
	}
	if len(k.PerWebsite) > 0 {
		own := make([]string, 0, len(k.PerWebsite))
		for w := range k.PerWebsite {
			own = append(own, w)
		}
		sort.Strings(own)
		m["own_rights"] = own
	}
	return m
}

func (s *Store) read(ctx context.Context) ([]byte, []Key, error) {
	raw, err := s.store.Get(ctx, StoreKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raw != nil && bytes.Equal(raw, s.raw) {
		return raw, s.keys, nil
	}
	var keys []Key
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, nil, fmt.Errorf("portal keys: %w", err)
	}
	s.raw, s.keys = raw, keys
	return raw, keys, nil
}

// List returns every key, newest first.
func (s *Store) List(ctx context.Context) ([]Key, error) {
	_, keys, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(keys)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out, nil
}

func (s *Store) ByID(ctx context.Context, id string) (*Key, error) {
	_, keys, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].ID == id {
			k := keys[i]
			return &k, nil
		}
	}
	return nil, store.ErrNotFound
}

// ByHash returns the key with the SHA-256 hash, compared in constant time.
func (s *Store) ByHash(ctx context.Context, hash string) (*Key, error) {
	_, keys, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	var found *Key
	for i := range keys {
		if subtle.ConstantTimeCompare([]byte(keys[i].Hash), []byte(hash)) == 1 {
			k := keys[i]
			found = &k
		}
	}
	if found == nil {
		return nil, store.ErrNotFound
	}
	return found, nil
}

// Update changes the list of keys with f and stores it when the stored list
// still is the one f saw. ctx may carry the transaction of an audit entry.
func (s *Store) Update(ctx context.Context, f func(keys []Key) ([]Key, error)) error {
	raw, err := s.store.Get(ctx, StoreKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var keys []Key
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("portal keys: %w", err)
		}
	}
	next, err := f(keys)
	if err != nil {
		return err
	}
	if len(next) > contract.MaxKeys {
		return errTooManyKeys
	}
	if next == nil {
		next = []Key{}
	}
	out, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return s.store.Put(ctx, StoreKey, out)
}

func (s *Store) readEnded(ctx context.Context) ([]byte, map[string]int64, error) {
	raw, err := s.store.Get(ctx, endedStoreKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.endedRaw != nil && bytes.Equal(raw, s.endedRaw) {
		return raw, s.ended, nil
	}
	var list []endedSession
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, nil, fmt.Errorf("ended sessions: %w", err)
	}
	m := make(map[string]int64, len(list))
	for _, e := range list {
		m[e.ID] = e.Until
	}
	s.endedRaw, s.ended = raw, m
	return raw, m, nil
}

// IsEnded reports whether a portal ended the session early.
func (s *Store) IsEnded(ctx context.Context, session string) (bool, error) {
	_, m, err := s.readEnded(ctx)
	if err != nil {
		return false, err
	}
	_, ok := m[session]
	return ok, nil
}

// End notes a session as ended until its expiry and drops the ends that are
// over. It tries again when the list changed meanwhile.
func (s *Store) End(ctx context.Context, session string, until, now time.Time) error {
	for range 5 {
		raw, err := s.store.Get(ctx, endedStoreKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var list []endedSession
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &list); err != nil {
				return fmt.Errorf("ended sessions: %w", err)
			}
		}
		list = slices.DeleteFunc(list, func(e endedSession) bool { return e.Until <= now.Unix() || e.ID == session })
		if len(list) >= maxEnded {
			return ErrEndedFull
		}
		list = append(list, endedSession{ID: session, Until: until.Unix()})
		out, err := json.Marshal(list)
		if err != nil {
			return err
		}
		err = s.store.Swap(ctx, endedStoreKey, raw, out)
		if !errors.Is(err, store.ErrChanged) {
			return err
		}
	}
	return store.ErrChanged
}

// FormatTime formats t as the store keeps it.
func FormatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

// ParseTime reads a time of the store; the zero time for none.
func ParseTime(s string) time.Time {
	t, _ := time.Parse(timeFormat, s)
	return t
}
