// Package config is what an operator can set for the storage: the settings of the Caddy module
// schild.storage, their defaults and their checks.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import "github.com/deutschland-schild/schild/gateway/feature/storage/retention"

// StorageConfig is the block storage of the global option schild. Where the data lies is no
// setting of the module: the data directory belongs to the whole gateway.
type StorageConfig struct {
	// Retention says how long data is kept.
	Retention retention.RetentionConfig `json:"retention"`
}

// SetDefaults fills in what is not set, but for what people can change in the dashboard.
func (c *StorageConfig) SetDefaults() { c.Retention.SetDefaults() }

// Check refuses settings no storage can run with. Call it after SetDefaults.
func (c *StorageConfig) Check() error { return c.Retention.Check() }
