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
	// CountInspection counts the rules that matched in a request, by their keys, and how
	// long the rules took for it.
	CountInspection(ruleKeys []string, took time.Duration, now time.Time)
}
