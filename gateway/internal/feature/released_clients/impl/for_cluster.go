package impl

import (
	"context"
	"net/netip"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedTables are the exceptions. One is the same on every gateway by all it says.
func (s *ReleasedClientsService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "ip_exceptions", Taken: func(ctx context.Context) { _ = s.Reload(ctx) }}}
}

// ForgetErasedClient drops the exceptions whose rows the group has deleted.
func (s *ReleasedClientsService) ForgetErasedClient(ctx context.Context, _ netip.Addr) error {
	return s.Reload(ctx)
}
