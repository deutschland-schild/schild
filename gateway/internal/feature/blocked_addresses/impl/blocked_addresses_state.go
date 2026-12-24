package impl

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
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
	sources []string // built once, not for every request it refuses
}

// NewBlockedAddressesState has no block until BlockedAddressesService.Load.
func NewBlockedAddressesState() *BlockedAddressesState {
	state := &BlockedAddressesState{}
	state.PutInForce(nil)
	return state
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*BlockedAddressesState) Destruct() error { return nil }

func (l *BlockedAddressesState) BlockedAddressesStage() hot_path.BlockedAddressesStage {
	return for_hot_path.NewBlockedAddressesStage(l)
}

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
		compiled := &compiledBlock{BlockedAddress: b, prefix: p, sources: []string{"website_block:" + b.ID}}
		byWebsite[b.Website] = append(byWebsite[b.Website], compiled)
	}
	l.inForce.Store(&blocksInForce{stored: blocks, byWebsite: byWebsite})
}

func (l *BlockedAddressesState) Match(website string, client netip.Addr, at time.Time) (sources []string) {
	list := l.inForce.Load().byWebsite[website]
	if len(list) == 0 || !client.IsValid() {
		return nil
	}
	client = client.Unmap()
	for _, b := range list {
		if !b.Expired(at) && b.prefix.Contains(client) {
			return b.sources
		}
	}
	return nil
}

var (
	_ blocked_addresses.CalledFromHotPath    = (*BlockedAddressesState)(nil)
	_ hot_path.ProvidesBlockedAddressesStage = (*BlockedAddressesState)(nil)
)
