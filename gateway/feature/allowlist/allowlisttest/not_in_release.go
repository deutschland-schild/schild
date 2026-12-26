//go:build !release

package allowlisttest

import (
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/internal"
)

// AllowlistPage is the list as the dashboard API answers.
type AllowlistPage = internal.AllowlistPage

// AllowlistEntry is one entry as the dashboard API answers.
type AllowlistEntry = internal.AllowlistEntry

// MyIP is what the dashboard API answers about the address of the caller.
type MyIP = internal.MyIP

// PortalAllowlistEntry is one entry of a website as the integration API answers.
type PortalAllowlistEntry = internal.PortalAllowlistEntry

// RequestedAllowlistEntry is what `schild allow` asks for, not checked yet.
type RequestedAllowlistEntry = internal.RequestedAllowlistEntry

// WebsiteAllowlistEntry is an own IP of one website as stored.
type WebsiteAllowlistEntry = internal.WebsiteAllowlistEntry

// WebsiteAllowlistKey is the row of schild.db with the own addresses of the websites.
const WebsiteAllowlistKey = internal.WebsiteAllowlistKey

// AllowCommand is `schild allow`.
var AllowCommand = internal.AllowCommand
