package for_cluster

import (
	"context"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// AllowlistOfGroup are the own addresses, those of the operator and those of the websites.
type AllowlistOfGroup interface {
	// Reload reads the stored addresses and puts them in force.
	Reload(ctx context.Context) error
	// TakeWebsiteEntries stores the entries of the websites in place of old, and reloads.
	TakeWebsiteEntries(ctx context.Context, old, value []byte) error
}

// SharedValues are the addresses the websites set for themselves. Each entry is one of its
// own. key is where they lie in schild.db.
func SharedValues(key string, list AllowlistOfGroup) []cluster.SharedValue {
	return []cluster.SharedValue{{Key: key, ListID: "id", Take: list.TakeWebsiteEntries}}
}

// SharedTables are the addresses of the operator.
func SharedTables(list AllowlistOfGroup) []cluster.SharedTable {
	return []cluster.SharedTable{{Class: contract.ClassAccess, Name: "allowlist", Taken: func(ctx context.Context) { _ = list.Reload(ctx) }}}
}
