package waf

import (
	"net/netip"
	"time"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// Instance and Effect are those of WAF.
	WAF
	// Released: the operator released this client from the rules of source ("crs", "local",
	// "crowdsec:<base id>") for a time.
	Released(client netip.Addr, source string, now time.Time) bool
}
