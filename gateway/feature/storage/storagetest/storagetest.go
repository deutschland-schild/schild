//go:build !release

// Package storagetest is what the tests of others need of the storage (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package storagetest

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/storage/internal"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// StorageService is the service of the module.
type StorageService = internal.StorageService

// MoveFirstStart has the data directory of db look as if the gateway had started first at at.
func MoveFirstStart(ctx context.Context, db *store.Store, at time.Time) error {
	if err := db.Delete(ctx, "installed_at_v1"); err != nil {
		return err
	}
	return db.NoteFirstStart(ctx, at)
}
