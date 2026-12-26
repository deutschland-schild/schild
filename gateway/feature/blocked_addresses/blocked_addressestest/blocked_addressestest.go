// Package blocked_addressestest is what the tests of others need of the blocks for one website
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package blocked_addressestest

import (
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/internal"
)

// BlockedAddress is an address or a network that is blocked for one website.
type BlockedAddress = internal.BlockedAddress

// NewBlockedAddressesState has no block yet.
func NewBlockedAddressesState() *internal.BlockedAddressesState {
	return internal.NewBlockedAddressesState()
}
