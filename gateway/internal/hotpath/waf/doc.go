// Package waf builds Coraza WAF instances from the rules of the three rule
// repositories (OWASP CRS, local rules, CrowdSec Hub rules) and analyses the
// matches of a transaction.
//
// Architecture: hot-path layer (internal/hotpath). Coraza runs in
// DetectionOnly mode and Schild decides afterwards what happens per repository
// and mode.
//
// Instances are immutable: a rule change builds a new instance in the
// background and swaps it atomically, so a request in flight keeps the
// instance it started with. This package never imports the SQLite store or the
// management APIs. See gateway/ARCHITECTURE.md.
package waf
