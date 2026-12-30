//go:build !release

// Package integration_apitest is what the tests of others need of the integration API
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package integration_apitest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/integration_api/internal"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api/internal/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// IntegrationAPIService is the service of the module.
type IntegrationAPIService = internal.IntegrationAPIService

// PortalSession is the answer to an opened session.
type PortalSession = internal.Session

// OperationOpenSession opens a session with a portal key.
const OperationOpenSession = internal.OpOpenSession

// OperationGetWebsite shows the website of a session.
const OperationGetWebsite = internal.OpGetWebsite

// OperationGetReport shows the report of a website.
const OperationGetReport = internal.OpGetReport

// PortalKey is a portal key as schild.db holds it.
type PortalKey = portal_api_keys.Key

// NewPortalKeys reads and writes the portal keys in schild.db.
func NewPortalKeys(database *store.Store) *portal_api_keys.Store {
	return portal_api_keys.NewStore(database)
}

// FormatPortalKeyTime is a time as a portal key holds it.
func FormatPortalKeyTime(t time.Time) string { return portal_api_keys.FormatTime(t) }

// PortalKeysStoreKey is the row of schild.db with the portal keys.
const PortalKeysStoreKey = portal_api_keys.StoreKey
