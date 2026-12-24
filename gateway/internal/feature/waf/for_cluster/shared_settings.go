package for_cluster

import (
	"context"
	"fmt"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// SettingsOfGroup are the settings of the rules that people changed at runtime.
type SettingsOfGroup interface {
	// TakeShared stores those of the group in place of old, and says whether they differ
	// from what the rules were built with.
	TakeShared(ctx context.Context, old, shared []byte) (differs bool, err error)
}

// SharedTables are the rules that were switched off, and why. rebuild builds the rules again
// from what is stored.
func SharedTables(rebuild func(context.Context)) []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "rule_decisions", Taken: rebuild}}
}

// SharedValues are what people changed of the settings, and who did. States and settings of
// the CRS need the rules built again.
func SharedValues(settings SettingsOfGroup, rebuild func(context.Context)) []cluster.SharedValue {
	take := func(ctx context.Context, old, shared []byte) error {
		differs, err := settings.TakeShared(ctx, old, shared)
		if err != nil {
			return fmt.Errorf("the settings of the rules of the group do not fit this node: %w", err)
		}
		if differs {
			rebuild(ctx)
		}
		return nil
	}
	return []cluster.SharedValue{{Key: waf.RuntimeConfigKey, Depth: 2, Take: take}, {Key: waf.RuleOwnersKey, Depth: 1}}
}
