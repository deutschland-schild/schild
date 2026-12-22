package modules

import "net/netip"

// What the behaviour rules and the modules that act on their blocks know of
// each other.

// EndsBlocks is who runs the blocks of clients.
type EndsBlocks interface {
	// EndBlocksOf ends the running blocks of the clients own is true for.
	EndBlocksOf(own func(netip.Addr) bool)
}
