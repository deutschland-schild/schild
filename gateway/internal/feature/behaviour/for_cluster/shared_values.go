package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// SettingsOfGroup is what people changed of the behaviour rules. Each method stores what the
// group has in place of old, and puts it in force.
type SettingsOfGroup interface {
	TakeRateLimits(ctx context.Context, old, value []byte) error
	TakeRuntimeConfig(ctx context.Context, old, value []byte) error
	TakeWebsiteBlocks(ctx context.Context, old, value []byte) error
}

// Keys are where the values lie in schild.db.
type Keys struct {
	RateLimits, RuntimeConfig, WebsiteBlocks string
}

// SharedValues are the changed settings, and the blocks for one website. Each field, each rate
// limit and each block is an entry of its own, so two gateways that change different ones both
// keep their change.
func SharedValues(keys Keys, settings SettingsOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{
		{Key: keys.RateLimits, ListID: "id", Take: settings.TakeRateLimits},
		// Deeper than any field.
		{Key: keys.RuntimeConfig, Depth: 8, Take: settings.TakeRuntimeConfig},
		{Key: keys.WebsiteBlocks, ListID: "id", Take: settings.TakeWebsiteBlocks},
	}
}
