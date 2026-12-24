package for_preflight

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// Checks are the settings of the retention people changed, and the space on the disk.
func Checks() preflight.Checks {
	return preflight.Checks{StoredSettings: droppedRetention, DiskSpace: checkDiskBudget}
}

// droppedRetention does not need the config: which settings are valid does not depend on it.
func droppedRetention(ctx context.Context, _ string, rows preflight.StoredRows) []string {
	if err := retention.CheckStored(ctx, rows); err != nil {
		return []string{err.Error()}
	}
	return nil
}
