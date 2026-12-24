package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// HumanCheckOfGroup are the keys of the browser check, and its policy for each website.
type HumanCheckOfGroup interface {
	// TakeHumanCheck stores what the group has in place of old, and puts it in force.
	TakeHumanCheck(ctx context.Context, old, value []byte) error
}

// SharedValues are the keys and the policies. Every gateway makes keys at its first start, and
// a visitor who passed the check at one has to pass at all: so one set holds for the group. Each
// website is an entry of its own. key is where all of it lies in schild.db.
func SharedValues(key string, check HumanCheckOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{{Key: key, Depth: 2, Take: check.TakeHumanCheck, OnceForGroup: true}}
}
