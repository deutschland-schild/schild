// Package blocked_addressestest is what the tests of others need of the blocks for one website
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package blocked_addressestest

import (
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/impl"
)

// NewBlockedAddressesState has no block yet.
func NewBlockedAddressesState() *impl.BlockedAddressesState {
	return impl.NewBlockedAddressesState()
}
