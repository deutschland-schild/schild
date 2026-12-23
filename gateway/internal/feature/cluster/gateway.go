package cluster

import (
	"context"
	"net/netip"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// Gateway is what the gateway does for its group. TEMPORARY: until the settings, the
// rule exceptions and the gate are modules.
type Gateway struct {
	// Shares is what the gateway itself shares.
	Shares SharesOfGateway
	// Retired are values an earlier build shared. This one neither hands them over
	// nor takes them.
	Retired map[string]bool
	// RetryRules builds the rules again when they did not build with what the group
	// sent. It is called before each look at the shared values.
	RetryRules func(ctx context.Context)
	// Ready: the gate is ready and this gateway is in service.
	Ready func() bool
	// Erase deletes what this gateway holds of a client that another gateway erased,
	// but for its blocks (SharesBlocks.TakeErasure).
	Erase func(ctx context.Context, client netip.Addr, e *contract.Erasure)
	// InstalledAt names the data directory by its first start, "" when unknown.
	InstalledAt func(ctx context.Context) string
	// StorageRoot is where Caddy keeps its certificates.
	StorageRoot func() string
}

// SharesOfGateway is what a module that shares something says of itself.
type SharesOfGateway interface {
	HasSharedValues
	HasSharedTables
}
