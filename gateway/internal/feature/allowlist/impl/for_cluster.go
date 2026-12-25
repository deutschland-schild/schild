package impl

import (
	"context"
	"net/netip"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedValues are the addresses the websites set for themselves. Each entry is one of its
// own.
func (s *AllowlistService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: WebsiteAllowlistKey, ListID: "id", Take: s.TakeWebsiteEntries}}
}

// SharedTables are the addresses of the operator.
func (s *AllowlistService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "allowlist", Taken: func(ctx context.Context) { _ = s.Reload(ctx) }}}
}

// ForgetErasedClient drops the entries whose rows the group has deleted.
func (s *AllowlistService) ForgetErasedClient(ctx context.Context, _ netip.Addr) error {
	return s.Reload(ctx)
}

// TakeWebsiteEntries takes the entries of the group in place of the stored ones.
func (s *AllowlistService) TakeWebsiteEntries(ctx context.Context, old, value []byte) error {
	s.websitesLock.Lock()
	defer s.websitesLock.Unlock()
	if err := s.store.Swap(ctx, WebsiteAllowlistKey, old, value); err != nil {
		return err
	}
	_ = s.Reload(ctx)
	return nil
}
