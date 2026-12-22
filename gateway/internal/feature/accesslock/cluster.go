package accesslock

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

var _ modules.HasSharedValues = (*Service)(nil)

// SharedValues are the locks and the maintenance modes of all websites.
func (a *Service) SharedValues() []modules.SharedValue {
	return []modules.SharedValue{{Key: StoreKey, Depth: 2, Take: a.takeShared}}
}

// takeShared takes the locks of the group in place of the stored ones: old is
// what this node holds, v what the group has.
func (a *Service) takeShared(ctx context.Context, old, v []byte) error {
	st := NewPersistentAccessLockState()
	if len(v) > 0 {
		if err := json.Unmarshal(v, st); err != nil {
			return err
		}
	}
	if st.Entries == nil {
		st.Entries = map[string]*Entry{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.core.Store.Swap(ctx, StoreKey, old, v); err != nil {
		return err
	}
	a.AccessLockState.Store(st)
	writeAccessActive(a.core, st)
	return nil
}
