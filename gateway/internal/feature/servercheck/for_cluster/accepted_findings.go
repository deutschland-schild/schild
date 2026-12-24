package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// AcceptedFindings are the accepted findings of all gateways of the group, as one JSON
// object. They lie in a table of schild.db.
type AcceptedFindings interface {
	// DumpClusterAccepted reads them. self is the id of this gateway in its group.
	DumpClusterAccepted(ctx context.Context, self string) ([]byte, error)
	// SwapClusterAccepted stores value when the table still says old, and returns
	// store.ErrChanged otherwise.
	SwapClusterAccepted(ctx context.Context, self string, old, value []byte) error
}

// SharedAcceptedFindings: each finding is an entry. group is asked at every read, because
// this gateway knows its id only once the group has started.
func SharedAcceptedFindings(findings AcceptedFindings, group func() cluster.Group) cluster.SharedValue {
	self := func() string {
		if g := group(); g != nil {
			if records := g.Records(); records != nil {
				return records.ID()
			}
		}
		return "" // there is nothing to share
	}
	return cluster.SharedValue{Key: "host_accepted", Depth: 1,
		Read: func(ctx context.Context) ([]byte, error) { return findings.DumpClusterAccepted(ctx, self()) },
		Take: func(ctx context.Context, old, value []byte) error {
			return findings.SwapClusterAccepted(ctx, self(), old, value)
		}}
}
