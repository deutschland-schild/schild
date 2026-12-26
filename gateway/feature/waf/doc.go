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
// The API of this package is unstable: it can change in any release (RFC-0153).
//
// The hot path has every request inspected (CalledFromHotPath): the module runs it through the
// rules and hands on which ones matched and what each repository does about it. The rules
// themselves never block. The decision is the hot path's, as is the answer when a request
// could not be inspected.
//
// Others can use:
//
//   - Rules: which repositories and settings are in force
//   - Inspections: how many requests are inspected at once and how long that takes, for the
//     monitoring, the agent API and the dashboard
//   - ruleset.RuleRepositories: the dashboard and the agent API show the repositories and
//     their rules, and switch them
//   - ruleset.RuleExceptions: the dashboard, the agent API and the integration API take one
//     field of a website off single rules
//   - a group of gateways runs the same rules of the CrowdSec Hub on each one, with
//     the same settings
//   - `schild preflight` says whether changed settings can be used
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
//	                                                            Inspector <-- request
//
// One request can keep the rules busy for a second, so the Inspector bounds them: an
// inspection needs one of a few slots, and expensive ones never get all of them. Who finds no
// slot in time, or takes too long, gets an error and no result.
//
// # Implementation details
//
//   - RuleRegistry: which repository is on, and which rules are disabled.
//   - RuleExceptions: the exceptions people and agents set, one grant for each rule of an
//     exception, so that gateways of a group never have to settle two of them.
//   - Composer: compiles the new set next to the running one. When that fails, the
//     running one stays. At the start, crowdsec rules that do not compile are left out;
//     rules of rules.d that do not compile stop the start.
//   - Engine: holds the engine.Instance that runs. A request keeps the one it began with.
//   - request_inspection.Inspector: an inspection that ran out of its time is cancelled, and keeps its slot
//     and its temporary files until it has really stopped. So abandoned work never adds up.
//   - WAFState.Finished: counts the hits of each rule and the time of the inspection, once for
//     each request, when it has ended. The counts are in memory and begin with the process.
//   - A website can have states of its own (`rules` in its site block). They come with the
//     websites of the config that runs, so both change together. A repository the
//     gateway has off stays off everywhere.
//   - WAFState holds all of this and outlives a reload, so the rules are not compiled again.
package waf
