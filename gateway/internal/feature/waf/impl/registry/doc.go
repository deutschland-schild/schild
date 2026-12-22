// Package registry holds the rule repositories of the gateway behind one
// interface (ADR-0004): crs (OWASP CRS, built into the binary), crowdsec (CrowdSec
// Hub virtual patches, internal/feature/waf_crowdsec) and local (the operator's rules.d). One
// Composer builds and swaps the WAF from their rules and checks the id range
// of each repository; one Registry answers what a rule does right now
// (contract/rules) on the request path and in both APIs, and is the one write
// path for repository states, syncs, resets and the decisions on single rules.
package registry
