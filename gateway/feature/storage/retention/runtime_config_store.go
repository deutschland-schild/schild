package retention

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// StoreKey is the row of schild.db that holds the RetentionRuntimeConfig. The gateways
// of a group share it, one record for each field.
const StoreKey = "retention_runtime_config_v1"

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
	config, err := readStored(ctx, st)
	if err != nil {
		log.Warn(notAppliedMsg, "err", err)
		s.notApplied.Store(true)
		return s
	}
	s.current.Store(&config)
	return s
}

// storedRows is schild.db (store.Store), or what stands for it in a check before a start.
type storedRows interface {
	// Get returns the row of key, store.ErrNotFound when there is none.
	Get(ctx context.Context, key string) ([]byte, error)
}

// readStored reads the value under StoreKey.
func readStored(ctx context.Context, rows storedRows) (RetentionRuntimeConfig, error) {
	raw, err := rows.Get(ctx, StoreKey)
	if errors.Is(err, store.ErrNotFound) {
		return RetentionRuntimeConfig{}, nil
	}
	if err != nil {
		return RetentionRuntimeConfig{}, err
	}
	return readRuntimeConfig(raw)
}

// CheckStored says, without a running gateway, what LoadRuntimeConfig would not apply.
// It changes nothing.
func CheckStored(ctx context.Context, rows storedRows) error {
	if _, err := readStored(ctx, rows); err != nil {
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

// Changes are what people changed. A value that the config of a gateway sets has no effect here.
func (s *RuntimeConfigStore) Changes() RetentionRuntimeConfig { return *s.current.Load() }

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
	entry := audit_log.One("settings.set", "storage", "",
		map[string]any{"storage": file.with(current)}, map[string]any{"storage": file.with(next)})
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
