package storage

import (
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Storage is schild.db, open.
type Storage interface {
	// Database is the open database with the newest schema. It is the same through every
	// reload, and it is open from Build of this module until every other module has
	// stopped. Who takes it in Connect uses it from Load on.
	Database() *store.Store
	// SizeCapUnreachable: schild.db stays above retention.max_size_mb although everything
	// that may go is gone (hint store_cap_unreachable, ADR-0011).
	SizeCapUnreachable() bool
}

// OpenForReading opens the schild.db of a data directory for somebody who needs a stored
// value before any module exists: a factory, or a command of the host. It changes no
// file, also not while a gateway runs. The error is os.ErrNotExist when there is no
// database yet, and store.ErrNeedsUpgrade for one of an older release: only Build upgrades
// it.
func OpenForReading(dataDir string) (*store.Store, error) {
	return store.OpenForReading(DatabasePath(dataDir))
}

// DatabasePath is where schild.db lies in a data directory.
func DatabasePath(dataDir string) string { return filepath.Join(dataDir, "schild.db") }
