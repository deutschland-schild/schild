package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

// useStorage takes schild.db from the storage of the first config.
//
// TEMPORARY (RFC-0174): the core shares values of modules a build lacks.
func (gw *Gateway) useStorage(set *moduleSet, from storage.Storage) {
	if gw.Store != nil {
		return // a reload: it is the same database
	}
	gw.Store = from.Database()
	gw.Audit = set.auditLog // the same through every reload
}
