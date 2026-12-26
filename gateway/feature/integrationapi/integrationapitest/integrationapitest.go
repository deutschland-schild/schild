//go:build !release

// Package integrationapitest is what the tests of others need of the integration API
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package integrationapitest

import (
	"github.com/deutschland-schild/schild/gateway/feature/integrationapi/impl"
)

// IntegrationAPIService is the service of the module.
type IntegrationAPIService = impl.IntegrationAPIService

// PortalSession is the answer to an opened session.
type PortalSession = impl.Session

// OperationOpenSession opens a session with a portal key.
const OperationOpenSession = impl.OpOpenSession

// OperationGetWebsite shows the website of a session.
const OperationGetWebsite = impl.OpGetWebsite

// OperationGetReport shows the report of a website.
const OperationGetReport = impl.OpGetReport
