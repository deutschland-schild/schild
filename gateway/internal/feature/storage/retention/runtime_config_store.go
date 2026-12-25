package retention

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// StoreKey is the row of schild.db that holds the RetentionRuntimeConfig. The gateways
// of a group share it, one record for each field.
const StoreKey = "retention_runtime_config_v1"

// sharedOverlayKey is where versions before StoreKey kept it, as the part retention of
// all settings of the dashboard.
const sharedOverlayKey = "settings_overlay_v1"

// notAppliedMsg goes to the log, to `schild status` and to `schild preflight`.
const notAppliedMsg = "how long data is kept was changed in the dashboard, but the stored value is not valid and is NOT applied: the Caddyfile and the defaults count. " +
	"Check the settings in the dashboard and save them again"

// RuntimeConfigStore holds the RetentionRuntimeConfig: in schild.db, with a copy in
// memory.
type RuntimeConfigStore struct {
	// dependencies
	store *store.Store

	// state
	changing   sync.Mutex // one change at a time
	current    atomic.Pointer[RetentionRuntimeConfig]
	notApplied atomic.Bool
}

// LoadRuntimeConfig reads what is stored. A value that is not valid does not keep the
// gateway from starting: it is not applied, and NotApplied says so.
func LoadRuntimeConfig(ctx context.Context, st *store.Store, log *slog.Logger) *RuntimeConfigStore {
	s := &RuntimeConfigStore{store: st}
	s.current.Store(&RetentionRuntimeConfig{})
	config, fromOverlay, err := readStored(ctx, st)
	if err != nil {
		log.Warn(notAppliedMsg, "err", err)
		s.notApplied.Store(true)
		return s
	}
	s.current.Store(&config)
	if fromOverlay {
		raw, err := json.Marshal(config)
		if err == nil {
			err = st.Put(ctx, StoreKey, raw)
		}
		if err != nil {
			// It is in force all the same, and the next start tries again.
			log.Error("the settings of the retention are not stored under their own key", "key", StoreKey, "err", err)
		}
	}
	return s
}

// storedRows is schild.db (store.Store), or what stands for it in a check before a start.
type storedRows interface {
	// Get returns the row of key, store.ErrNotFound when there is none.
	Get(ctx context.Context, key string) ([]byte, error)
}

// readStored reads the value under StoreKey. When there is none yet, it is the one an
// older version stored.
func readStored(ctx context.Context, rows storedRows) (config RetentionRuntimeConfig, fromOverlay bool, err error) {
	raw, err := rows.Get(ctx, StoreKey)
	if err == nil {
		config, err = readRuntimeConfig(raw)
		return config, false, err
	}
	if !errors.Is(err, store.ErrNotFound) {
		return config, false, err
	}
	raw, err = rows.Get(ctx, sharedOverlayKey)
	if errors.Is(err, store.ErrNotFound) {
		return config, false, nil
	}
	if err != nil {
		return config, false, err
	}
	var overlay struct {
		Retention json.RawMessage `json:"retention"`
	}
	if json.Unmarshal(raw, &overlay) != nil || len(overlay.Retention) == 0 {
		return config, false, nil
	}
	config, err = readRuntimeConfig(overlay.Retention)
	return config, err == nil, err
}

// CheckStored says, without a running gateway, what LoadRuntimeConfig would not apply.
// It changes nothing.
func CheckStored(ctx context.Context, rows storedRows) error {
	if _, _, err := readStored(ctx, rows); err != nil {
		return fmt.Errorf("%s (%w)", notAppliedMsg, err)
	}
	return nil
}

// NotApplied reports that the stored value was not valid at the start. It ends with the
// next change.
func (s *RuntimeConfigStore) NotApplied() bool { return s.notApplied.Load() }

// EffectiveConfig is what counts for a gateway with this config.
func (s *RuntimeConfigStore) EffectiveConfig(file RetentionConfig) RetentionInForce {
	return file.with(*s.current.Load())
}

// Change stores the fields that change sets, with the entry of the audit log in the
// same transaction. After an error everything is as before. ErrSetInConfig: file sets
// another value for one of them.
func (s *RuntimeConfigStore) Change(ctx context.Context, audit audit_log.RecordsChanges, file RetentionConfig, change RetentionRuntimeConfig) error {
	if err := file.checkRequest(change); err != nil {
		return err
	}
	s.changing.Lock()
	defer s.changing.Unlock()
	current := *s.current.Load()
	next := current.with(change)
	if err := next.Check(); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	entry := audit_log.One("settings.set", "retention", "",
		map[string]any{"retention": file.with(current)}, map[string]any{"retention": file.with(next)})
	if err := audit.Change(ctx, entry, func(ctx context.Context) error { return s.store.Put(ctx, StoreKey, raw) }); err != nil {
		return err
	}
	s.use(next)
	return nil
}

// TakeFromGroup stores the value of the group in place of old (store.Swap). An empty
// one means that nobody changed anything.
func (s *RuntimeConfigStore) TakeFromGroup(ctx context.Context, old, value []byte) error {
	var next RetentionRuntimeConfig
	if len(value) > 0 {
		var err error
		if next, err = readRuntimeConfig(value); err != nil {
			return err
		}
	}
	s.changing.Lock()
	defer s.changing.Unlock()
	if err := s.store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	s.use(next)
	return nil
}

func (s *RuntimeConfigStore) use(config RetentionRuntimeConfig) {
	s.current.Store(&config)
	s.notApplied.Store(false)
}
