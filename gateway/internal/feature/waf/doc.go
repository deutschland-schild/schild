// Package waf inspects requests with rules, before they reach a website:
//
//   - OWASP CRS: common attacks (e.g. SQL injection, cross-site scripting)
//   - CrowdSec Hub: known holes of single applications, by CVE
//   - rules of your own, the files in rules.d
//
// Each of these rule repositories is off, only detects, or blocks.
//
// A caller opens a transaction of an Instance for each request and feeds it with
// ProcessHeaders and ReadBody, which refuse what is over the hard Limits. The Analysis
// says which rules matched. The rules themselves never block: what a match leads to is
// the decision of the caller, for each repository and mode.
package waf
