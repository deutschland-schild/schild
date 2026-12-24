package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// LocksOfGroup are the access locks and maintenance modes of all websites.
type LocksOfGroup interface {
	// TakeLocks stores the locks of the group in place of old, and puts them in force.
	TakeLocks(ctx context.Context, old, value []byte) error
}

// SharedValues are the locks. Each website is an entry of its own, so two gateways that lock
// different ones both keep their change. key is where they lie in schild.db.
func SharedValues(key string, locks LocksOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{{Key: key, Depth: 2, Take: locks.TakeLocks}}
}
