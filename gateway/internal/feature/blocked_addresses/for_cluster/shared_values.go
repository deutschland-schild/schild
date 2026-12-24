package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// BlocksOfGroup are the blocks of all websites.
type BlocksOfGroup interface {
	// TakeBlocks stores what the group has in place of old, and puts it in force.
	TakeBlocks(ctx context.Context, old, value []byte) error
}

// SharedValues are the blocks, each an entry of its own, so two gateways that change
// different ones both keep their change. key is where they lie in schild.db.
func SharedValues(key string, blocks BlocksOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{{Key: key, ListID: "id", Take: blocks.TakeBlocks}}
}
