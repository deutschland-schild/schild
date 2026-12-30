package internal

import (
	"context"
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
)

// SharedValues are the locks and the maintenance modes. Each website is an entry of its own,
// so two gateways that lock different ones both keep their change.
func (a *AccessLockService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: StoreKey, Depth: 2, Take: a.TakeLocks}}
}

// TakeLocks takes the locks of the group in place of the stored ones: old is
// what this node holds, value what the group has.
func (a *AccessLockService) TakeLocks(ctx context.Context, old, value []byte) error {
	shared := NewPersistentAccessLockState()
	if len(value) > 0 {
		if err := json.Unmarshal(value, shared); err != nil {
			return err
		}
	}
	if shared.Entries == nil {
		shared.Entries = map[string]*access_page.StoredAccessProtection{}
	}
	a.changeLock.Lock()
	defer a.changeLock.Unlock()
	if err := a.store.Swap(ctx, StoreKey, old, value); err != nil {
		return err
	}
	a.AccessLockState.PutInForce(shared)
	writeActiveProtections(a.core, shared)
	return nil
}
