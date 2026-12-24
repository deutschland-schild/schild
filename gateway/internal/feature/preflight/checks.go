package preflight

import (
	"context"
	"io"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
)

// ProvidesPreflightChecks is a factory with something to check before a start. A fresh value of
// each module of the build is asked, before Build and without a gateway, so its own settings
// are empty.
type ProvidesPreflightChecks interface {
	PreflightChecks() Checks
}

// Checks are those of one module. What it leaves out is nil, so the zero value checks
// nothing.
//
// Each gets the path of the config and reads the settings of its module there
// (caddy_config.ModuleSettings). A line starts with "ok        ", "note      " or
// "WARN      ", and names no secret. An error means that the gateway would not start.
type Checks struct {
	// Keys adds the keys and certificates of the module to report, which refuses those of
	// the test lab. `schild run` asks too.
	Keys func(configPath string, report *preflight.Report) error
	// StoredSettings says what a start would not apply of the settings stored in rows, one
	// text without a mark for each.
	StoredSettings func(ctx context.Context, configPath string, rows StoredRows) []string
	// Host says what the module finds on this host.
	Host func(configPath string, getenv func(string) string) ([]string, error)
	// Addresses says who reaches the listeners of the module.
	Addresses func(configPath string) ([]string, error)
	// DiskSpace writes to out whether what the gateway may store fits on the disk of dataDir.
	// site is the schild.yaml in the config. `schild run` asks too, and out goes nowhere then.
	DiskSpace func(out io.Writer, configPath string, site *config.Site, dataDir string) error
}

// StoredRows is schild.db (store.Store). The interface keeps the store out of the modules on
// the way of a request.
type StoredRows interface {
	// Get returns the row of key, store.ErrNotFound when there is none.
	Get(ctx context.Context, key string) ([]byte, error)
	// GetOrNil returns nil when there is none.
	GetOrNil(ctx context.Context, key string) ([]byte, error)
}
