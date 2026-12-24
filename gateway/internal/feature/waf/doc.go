// Package waf inspects requests with rules, before they reach a website.
//
// # Problem
//
// Websites have holes, and attackers know them before the operator has installed the update.
// Rules recognise such requests, from three rule repositories:
//
//   - OWASP CRS: common attacks (e.g. SQL injection, cross-site scripting)
//   - CrowdSec Hub: known holes of single applications, by CVE
//   - rules of your own, the files in rules.d
//
// Each of these rule repositories is off, only detects, or blocks.
//
// # API
//
// The gate asks WAF for the Instance that runs, and opens a transaction of it for each
// request. for_hot_path feeds that with ProcessHeaders and ReadBody, which refuse what is over
// the hard_limits of the hot path. The Analysis says which rules matched. The rules themselves never block: what a
// match leads to is the decision of the gate, which asks Effect for each repository and mode.
//
// Others can use:
//
//   - Rules: which repositories and settings are in force
//   - ruleset.RuleRepositories: the dashboard and the agent API show the repositories and
//     their rules, and switch them
//   - for_cluster: a group of gateways runs the same rules of the CrowdSec Hub on each one, with
//     the same settings
//   - ChecksStoredSettings: for_preflight asks whether changed settings can be used
//
// The operator uses `schild rules` on the host.
//
// # Implementation idea
//
// The rules of all repositories are built into one set, which is swapped while requests go on:
//
//	crs ------+
//	crowdsec -+--> registry.RuleRegistry --> registry.Composer --> engine.Engine --> matches
//	local ----+                                                         ^
//	                                                                 request
//
// # Implementation details
//
//   - RuleRegistry: which repository is on, and which rules are disabled.
//   - Composer: compiles the new set next to the running one. When that fails, the
//     running one stays. At the start, crowdsec rules that do not compile are left out;
//     rules of rules.d that do not compile stop the start.
//   - Engine: holds the engine.Instance that runs. A request keeps the one it began with.
//   - WAFState holds all of this and outlives a reload, so the rules are not compiled again.
package waf
