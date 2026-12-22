// Package waf_crowdsec runs the public CrowdSec Hub rules of the rule repository
// crowdsec (FEAT-02, ADR-0004, contracts/crowdsec-hub.md): which set loads, the hourly
// update, the reset to the image snapshot and the per-rule facts the effect
// needs (origin, settling, decisions). The rules themselves are
// contract/crowdsec, the effect is contract/rules, the repository around it is
// internal/feature/waf/impl/registry.
//
// No account, no Central API, no IP lists, nothing is sent to CrowdSec: one
// public file is fetched, and the only thing its host learns is the address of
// the server. Nothing here runs on a request path except Lookup, an atomic
// read. A failed, slow or hostile update never touches the running rules, and
// a start never fails because of this source.
package waf_crowdsec
