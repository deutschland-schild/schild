package impl

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SharedTables are the exceptions. One is the same on every gateway by all it says.
func (s *ReleasedClientsService) SharedTables() []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "ip_exceptions", Taken: func(ctx context.Context) { _ = s.Reload(ctx) }}}
}
