package monitoring

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// SharedRequestRing is the request ring as the group shares it. A gateway of a group
// numbers those it serves, and the others ask for what came after the last one
// they have (impl/for_cluster.go).
type SharedRequestRing interface {
	// Tee starts the numbers, and keeps the newest max requests in memory for the
	// others.
	Tee(max, maxBytes int)
	// Served returns the requests after a number, the lowest number that can
	// still be had, and the number to ask with next.
	Served(after uint64, limit, maxBytes int) (rows []reqring.RequestEntry, first, next uint64)
	// ServedNext is the number the next request gets. ServedEpoch names the run
	// of numbers: with another one they begin anew.
	ServedNext() uint64
	ServedEpoch() string
	// AddForeignWait stores requests of another gateway, in order, and waits while
	// the disk is behind. It returns how many it took before ctx ended. Backlog is
	// how many wait for the disk, and how many fit.
	AddForeignWait(ctx context.Context, rows []reqring.RequestEntry) int
	Backlog() (waiting, room int)
}
