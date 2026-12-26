//go:build !release

// Package storagetest is what the tests of others need of the storage (CODING_GUIDELINES.md,
// section 8). TEST ONLY.
package storagetest

import (
	"github.com/deutschland-schild/schild/gateway/feature/storage/internal"
)

// StorageService is the service of the module.
type StorageService = internal.StorageService
