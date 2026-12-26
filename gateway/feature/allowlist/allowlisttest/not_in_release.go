//go:build !release

package allowlisttest

import (
	"github.com/deutschland-schild/schild/gateway/feature/allowlist/impl"
)

// AllowlistPage is the list as the dashboard API answers.
type AllowlistPage = impl.AllowlistPage

// AllowlistEntry is one entry as the dashboard API answers.
type AllowlistEntry = impl.AllowlistEntry

// MyIP is what the dashboard API answers about the address of the caller.
type MyIP = impl.MyIP

// PortalAllowlistEntry is one entry of a website as the integration API answers.
type PortalAllowlistEntry = impl.PortalAllowlistEntry

// WebsiteAllowlistKey is the row of schild.db with the own addresses of the websites.
const WebsiteAllowlistKey = impl.WebsiteAllowlistKey

// AllowCommand is `schild allow`.
var AllowCommand = impl.AllowCommand
