package for_cluster

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// PoliciesOfGroup are the crawler policies of all websites.
type PoliciesOfGroup interface {
	// TakePolicies stores the policies of the group in place of old, and puts them in force.
	TakePolicies(ctx context.Context, old, value []byte) error
}

// SharedValues are the policies. Each website is an entry of its own, so two gateways that
// change different ones both keep their change. key is where they lie in schild.db.
func SharedValues(key string, policies PoliciesOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{{Key: key, Depth: 2, Take: policies.TakePolicies}}
}
