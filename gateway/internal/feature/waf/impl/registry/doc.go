// Package registry holds the rule repositories (ADR-0004), each a Repository:
//
//   - crs: the OWASP CRS, built into the binary
//   - crowdsec: the rules of the CrowdSec Hub (package waf_crowdsec)
//   - local: the operator's files in rules.d
//
// The RuleRegistry says what a rule does right now (contract/rules), and is the one way
// to change a repository or to disable a rule. The Composer builds the rules of all
// repositories into the running WAF, and checks that each keeps to its range of ids.
package registry
