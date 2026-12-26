//go:build !release

package blocked_addressestest

import (
	"github.com/deutschland-schild/schild/gateway/feature/blocked_addresses/impl"
)

// BlockedAddressesService is the service of the module.
type BlockedAddressesService = impl.BlockedAddressesService

// BlockedAddressEntry is one block as the integration API answers.
type BlockedAddressEntry = impl.BlockEntry

// BlockedAddressesStoreKey is the row of schild.db with the blocks.
const BlockedAddressesStoreKey = impl.StoreKey
