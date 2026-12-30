package cluster

import (
	"net/netip"
)

// SharedCounts are the requests that a module counts for the whole group. The
// counts are JSON that only the module reads.
type SharedCounts interface {
	// ShareCounts starts to note what is counted here for the others. false: nothing is
	// counted here, so there is nothing to share and nothing to take. NewCounts
	// returns the notes since the last call, nil for none; TakeCounts adds those
	// of another gateway.
	ShareCounts() bool
	NewCounts() []byte
	TakeCounts(counts []byte)
	// AllCounts returns what this gateway holds, page by page, for one that
	// starts. next is the cursor of the page after it, below zero after the last.
	AllCounts(cursor int) (page []byte, next int, err error)
	// TakeAllCounts takes the pages of another gateway, all or none. raise: they
	// were taken before, so it only brings up what is below them. It leaves out
	// the clients skip is true for.
	TakeAllCounts(pages [][]byte, raise bool, skip func(client netip.Prefix) bool) error
}

// NoSharedCounts counts nothing. It stands for the module in a build without it.
var NoSharedCounts SharedCounts = noSharedCounts{}

type noSharedCounts struct{}

func (noSharedCounts) ShareCounts() bool { return false }

func (noSharedCounts) NewCounts() []byte { return nil }

func (noSharedCounts) TakeCounts([]byte) {}

func (noSharedCounts) AllCounts(int) (page []byte, next int, err error) { return nil, -1, nil }

func (noSharedCounts) TakeAllCounts([][]byte, bool, func(client netip.Prefix) bool) error { return nil }

var _ SharedCounts = noSharedCounts{}
