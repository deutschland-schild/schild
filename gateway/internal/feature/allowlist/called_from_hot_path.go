package allowlist

import (
	"net/netip"
	"time"
)

// CalledFromHotPath is the part of Allowlist that runs with every request. NoAllowlist stands
// for it in a build without the module.
type CalledFromHotPath interface {
	// Lookup looks for addr among the own addresses of the operator and of website. Without a
	// website only those of the operator count. It compares with entries in memory and
	// resolves no name.
	Lookup(addr netip.Addr, website string, at time.Time) OwnAddress
}

// OwnAddress says whether an address is an own one.
type OwnAddress struct {
	// Level is AllowNoBlock or AllowBypassWAF, "" for a foreign address.
	Level string
	// OfWebsite: it is an own address of the website alone, not of the operator.
	OfWebsite bool
}
