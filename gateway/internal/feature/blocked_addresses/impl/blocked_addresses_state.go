package impl

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// BlockedAddressesState holds the blocks in force (FEAT-04 §7, ADR-0009). It outlives a
// reload of the config: the service of the config before still answers requests, and a block
// set through one of the two is in force for both.
type BlockedAddressesState struct {
	changeLock sync.Mutex // held from reading the blocks to storing the next ones
	inForce    atomic.Pointer[blocksInForce]
	loaded     bool // BlockedAddressesService.Load has read schild.db
}

type blocksInForce struct {
	stored    []blocked_addresses.BlockedAddress
	byWebsite map[string][]*compiledBlock
}

type compiledBlock struct {
	blocked_addresses.BlockedAddress
	prefix  netip.Prefix
	sources []decisions.Source // built once, not for every request it refuses
}

// NewBlockedAddressesState has no block until BlockedAddressesService.Load.
func NewBlockedAddressesState() *BlockedAddressesState {
	state := &BlockedAddressesState{}
	state.PutInForce(nil)
	return state
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*BlockedAddressesState) Destruct() error { return nil }

// PutInForce replaces all blocks. Invalid entries are skipped.
func (l *BlockedAddressesState) PutInForce(blocks []blocked_addresses.BlockedAddress) {
	byWebsite := map[string][]*compiledBlock{}
	for _, b := range blocks {
		if b.Website == "" {
			continue
		}
		p, err := integrationapi.ParseWebsitePrefix(b.IP, b.CIDR)
		if err != nil {
			continue
		}
		compiled := &compiledBlock{BlockedAddress: b, prefix: p, sources: []decisions.Source{decisions.NewSource("website_block", b.ID)}}
		byWebsite[b.Website] = append(byWebsite[b.Website], compiled)
	}
	l.inForce.Store(&blocksInForce{stored: blocks, byWebsite: byWebsite})
}

var _ blocked_addresses.CalledFromHotPath = (*BlockedAddressesState)(nil)
