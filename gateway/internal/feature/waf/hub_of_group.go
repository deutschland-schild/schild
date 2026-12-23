package waf

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// HubOfGroup is what a group of gateways needs of the source of the hub rules,
// so that every node runs the same set (ADR-0010).
type HubOfGroup interface {
	SharedIndex() (ruleset.IndexInfo, []byte, bool)
	WantsIndex(ruleset.IndexInfo) bool
	TakeIndex(ctx context.Context, in ruleset.IndexInfo, gz []byte) error
	// SetOnReset and ResetOfGroup make a reset hold for the group.
	SetOnReset(func(at time.Time))
	ResetOfGroup(ctx context.Context, at time.Time) error
}
