package storage

import (
	"context"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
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

	// Retention is how long data is kept: the config, and where it says nothing, what people
	// changed in the dashboard.
	Retention() retention.RetentionInForce
	// FixedRetention are the names of the values the config sets. Nobody can change them.
	FixedRetention() []string
	// ChangeRetention changes the values that change sets. retention.ErrSetInConfig: one of
	// them is fixed. It is in force and in the audit log when the call returns, and the group
	// gets it. An error means that nothing changed.
	ChangeRetention(ctx context.Context, change retention.RetentionRuntimeConfig) error
	// RetentionNotApplied: what people changed before was not valid at the start and is not
	// applied, and nobody has saved it again since (FEAT-12).
	RetentionNotApplied() bool
	// RecordSettings notes for the charts that settings changed, when the ones in force are
	// others than at the last note. A module calls it once a change of its own settings is
	// in force. The storage does it for a new config and for its own settings.
	RecordSettings(ctx context.Context)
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
