// Package config is what an operator can set for the storage: the settings of the Caddy module
// schild.storage, their defaults and their checks.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import "github.com/deutschland-schild/schild/gateway/feature/storage/retention"

// StorageConfig is the block storage of the global option schild. Where the data lies is no
// setting of the module: the data directory belongs to the whole gateway.
type StorageConfig struct {
	// RetentionConfig says how long data is kept.
	retention.RetentionConfig
}
