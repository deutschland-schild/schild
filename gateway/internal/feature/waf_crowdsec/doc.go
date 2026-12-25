// Package waf_crowdsec keeps the public rules of the CrowdSec Hub up to date, for the rule
// repository crowdsec (FEAT-02, ADR-0004, contracts/crowdsec-hub.md).
//
// # Problem
//
// New holes in web applications get a rule in the CrowdSec Hub soon. A gateway should have it
// without a new release, and without trusting whatever the hub sends.
//
// It needs no account, no Central API and no IP lists, and nothing is sent to CrowdSec: one
// public file is fetched, and the only thing its host learns is the address of the server.
//
// # API
//
// The rule repositories (internal/feature/waf/impl/registry) use a Source:
//
//   - Prepare chooses the rules before the first WAF is built, Run looks for new ones
//   - Lookup says what the effect of a rule needs (origin, settling, decisions). It is the only
//     call on a request path, an atomic read
//   - Rules and Summary are for the lists, Reset goes back to the snapshot of the image
//
// The rules themselves are contract/crowdsec, the effect is contract/rules.
//
// # Implementation idea
//
//	hub, every interval_s ---+
//	                         +--> checks, build, measured cost --> running WAF, schild.db
//	node of the group -------+              |
//	                                        v
//	                             refused: the running rules stay
//
// # Implementation details
//
//   - A failed, slow or hostile update never touches the running rules, and a start never
//     fails because of this source.
//   - A node of a group hands a new index to the others. They take it through the same checks
//     as a download of their own (share.go).
package waf_crowdsec
