package cluster

import (
	"net/netip"
)

// SharesCounts is the module that counts requests for the whole group. The
// counts are JSON that only the module reads.
type SharesCounts interface {
	// ShareCounts starts to note what is counted here for the others. NewCounts
	// returns the notes since the last call, nil for none; TakeCounts adds those
	// of another gateway.
	ShareCounts()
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
