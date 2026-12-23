//go:build !release

package main

import (
	"fmt"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/vectors"
	"github.com/deutschland-schild/schild/contract/websites"
)

// Draft (D110, MVP-34): the website scope (website-scope.md).
func genWebsiteScope(g *gen) {
	const c = "website-scope"
	ctx := vectors.Context{}
	type M = map[string]any
	type L = []any
	ok := func(name, desc string, m M) {
		res, err := websites.RunScopeVector(mustJSON(m))
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.addResult(c, name, true, "", desc, ctx, mustJSON(m), m, res)
	}
	bad := func(name, desc string, m M) {
		if _, err := websites.RunScopeVector(mustJSON(m)); contract.CodeOf(err) != contract.CodeSchema {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.add(c, name, false, contract.CodeSchema, desc, ctx, mustJSON(m), m)
	}

	// Section 2: the scope of a key.
	scope := func(path string) M { return M{"op": "scope", "path": path} }
	ok("scope-rule-state", "The state of a rule repository is a setting of a website.", scope("rules.crs.state"))
	ok("scope-crowdsec-state", "Also of the CrowdSec rules.", scope("rules.crowdsec.state"))
	ok("scope-local-state", "Also of the local rules.", scope("rules.local.state"))
	ok("scope-threshold", "The blocking threshold of the CRS.", scope("rules.crs.inbound_anomaly_threshold"))
	ok("scope-rules-off", "Single rules off: a list that adds to the list of the gateway.", scope("rules.crs.disabled_rules"))
	ok("scope-crowdsec-rules-off", "The same for CrowdSec rules.", scope("rules.crowdsec.disabled_rules"))
	ok("scope-local-rules-off", "The same for local rules.", scope("rules.local.disabled_rules"))
	ok("scope-paranoia", "The paranoia level stays with the gateway: it selects the rules the one WAF instance loads.", scope("rules.crs.paranoia_level"))
	ok("scope-rules", "The section itself has the scope of the gateway; single keys in it differ.", scope("rules"))
	ok("scope-local-dir", "The directory of the local rules.", scope("rules.local.dir"))
	ok("scope-crowdsec-update", "The updates of the CrowdSec rules.", scope("rules.crowdsec.auto_update"))
	ok("scope-scenarios", "The scenarios, as a section.", scope("behaviour.scenarios"))
	ok("scope-scenario-mode", "A key below takes the scope of the key above it.", scope("behaviour.scenarios.path_probing.mode"))
	ok("scope-scenario-threshold", "To the last key.", scope("behaviour.scenarios.aggressive_crawl.thresholds.baseline_factor"))
	ok("scope-presets", "The presets: one value, a website has its own list or the list of the gateway.", scope("behaviour.presets"))
	ok("scope-preset-limits", "The mode of the preset limits.", scope("behaviour.preset_limits"))
	ok("scope-preset-limit-modes", "The mode per preset limit, a map.", scope("behaviour.preset_limit_modes"))
	ok("scope-preset-limit-mode", "One key of that map.", scope("behaviour.preset_limit_modes.preset-wordpress-login"))
	ok("scope-rate-limits", "Rate limits: every item names its website itself.", scope("behaviour.rate_limits"))
	g.retire(c, true) // scope-allowlist: own IPs are no key of schild.yaml any more (RFC-0153)
	ok("scope-distributed", "The distributed detectors stay with the gateway.", scope("behaviour.distributed"))
	ok("scope-distributed-below", "And everything below them.", scope("behaviour.distributed.detectors.route_wave.mode"))
	ok("scope-behaviour", "The section behaviour.", scope("behaviour"))
	ok("scope-body-limit", "Limits of the WAF.", scope("waf.request_body_limit_bytes"))
	ok("scope-retention", "Retention.", scope("retention.raw_ip_days"))
	g.retire(c, true) // scope-cluster (its settings lie in the JSON of Caddy, RFC-0153)
	ok("scope-node-name", "A key at the top.", scope("node_name"))
	ok("scope-waiting-page", "The waiting page.", scope("waiting_page.enabled"))
	bad("scope-unknown", "A key schild.yaml does not have.", scope("rules.crs.mode"))
	bad("scope-below-a-value", "Nothing is below a value.", scope("rules.crs.state.block"))
	bad("scope-into-a-list", "The keys of an item of a list have no path.", scope("behaviour.rate_limits.route"))
	bad("scope-path-form", "A path is keys joined by one dot.", scope("rules..crs"))
	bad("scope-without-path", "The path is required.", M{"op": "scope"})

	// Section 3: which value holds.
	value := func(path string, kv ...any) M {
		m := M{"op": "value", "path": path}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	const state = "rules.crs.state"
	ok("value-website-runtime", "The value set for the website at runtime comes first.", value(state, "website_runtime", "off", "website_file", "detect", "gateway_runtime", "block", "gateway_file", "block", "default", "block"))
	ok("value-website-file", "Then the value of the website in the file.", value(state, "website_file", "detect", "gateway_runtime", "block", "gateway_file", "off", "default", "block"))
	ok("value-gateway-runtime", "A website without a value inherits: the gateway value set at runtime.", value(state, "gateway_runtime", "detect", "gateway_file", "off", "default", "block"))
	ok("value-gateway-file", "Then the gateway value of the file.", value(state, "gateway_file", "off", "default", "block"))
	ok("value-default", "Then the default.", value(state, "default", "block"))
	ok("value-none", "A key without a default and without a value.", value("behaviour.scenarios.path_probing.thresholds.count"))
	ok("value-locked", "A locked path: the value set at runtime does not hold, the gateway value does.", value(state, "locked", true, "website_runtime", "off", "gateway_file", "block", "default", "block"))
	ok("value-locked-file", "A lock does not touch the value of the website in the file.", value(state, "locked", true, "website_runtime", "off", "website_file", "detect", "default", "block"))
	ok("value-locked-nothing-set", "A locked path without a website value.", value(state, "locked", true, "default", "block"))
	ok("value-number", "A number.", value("rules.crs.inbound_anomaly_threshold", "website_runtime", 10, "default", 5))
	ok("value-list", "A list that is one value: the list of the website in place of the list of the gateway.", value("behaviour.presets", "website_file", L{"wordpress"}, "gateway_file", L{"laravel", "generic"}))
	ok("value-map-key", "One key of a map.", value("behaviour.preset_limit_modes.preset-wordpress-login", "website_runtime", "observe", "gateway_file", "block"))
	ok("value-union", "Rules off add up: what the gateway leaves out is out on the website too.", value("rules.crs.disabled_rules", "website_runtime", L{"942100"}, "website_file", L{"920350", "942100"}, "gateway_file", L{"941100"}, "default", L{}))
	ok("value-union-inherited", "Without a list of the website: the list of the gateway.", value("rules.crs.disabled_rules", "gateway_runtime", L{"942100"}, "gateway_file", L{"941100"}, "default", L{}))
	ok("value-union-locked", "A locked list: what was set at runtime for the website does not count.", value("rules.crowdsec.disabled_rules", "locked", true, "website_runtime", L{"crowdsecurity/vpatch-CVE-2026-0001"}, "gateway_file", L{"crowdsecurity/vpatch-CVE-2026-0002"}))
	ok("value-union-empty-website", "An empty list of the website is still its own value.", value("rules.local.disabled_rules", "website_file", L{}, "gateway_file", L{"100200"}))
	ok("value-union-none", "No list at all.", value("rules.local.disabled_rules"))
	bad("value-gateway-scope", "A key of the gateway has no website value.", value("rules.crs.paranoia_level", "website_runtime", 2, "default", 1))
	bad("value-section", "A section is not one value.", value("behaviour.scenarios", "default", M{}))
	bad("value-items", "Rate limits are items that name their website, not a value of a website.", value("behaviour.rate_limits", "website_file", L{}))
	bad("value-unknown", "A key schild.yaml does not have.", value("rules.crs.mode", "default", "block"))
	bad("value-null", "null is not a value.", value(state, "website_runtime", nil, "default", "block"))
	bad("value-union-not-list", "A list of rules is a list.", value("rules.crs.disabled_rules", "website_runtime", "942100"))
	bad("value-union-not-texts", "Of texts.", value("rules.crs.disabled_rules", "gateway_file", L{942100}))
	bad("value-unknown-layer", "No further layer.", value(state, "portal", "off"))

	// Section 3: a call at runtime.
	set := func(path string, clear bool, locked ...any) M {
		m := M{"op": "set", "path": path, "locked": append(L{}, locked...)}
		if clear {
			m["clear"] = true
		}
		return m
	}
	ok("set", "A website value is set.", set(state, false))
	ok("set-union", "A rule off for a website.", set("rules.crs.disabled_rules", false))
	ok("set-map-key", "The mode of one preset limit.", set("behaviour.preset_limit_modes.preset-wordpress-login", false))
	ok("set-locked", "A locked path takes no value at runtime.", set(state, false, state))
	ok("set-locked-above", "A lock on a section holds for every key below it.", set("behaviour.scenarios.path_probing.mode", false, "behaviour.scenarios"))
	ok("set-locked-other", "A lock on another key.", set(state, false, "rules.crs.inbound_anomaly_threshold", "behaviour.scenarios"))
	ok("set-locked-prefix", "A lock on a key whose name only begins the same.", set("behaviour.preset_limit_modes.preset-wordpress-login", false, "behaviour.preset_limit"))
	ok("set-clear-locked", "Taking a value away is not refused by a lock.", set(state, true, state))
	ok("set-clear", "Back to the value of the gateway.", set(state, true))
	ok("set-gateway-scope", "A key of the gateway is no setting of a website.", set("rules.crs.paranoia_level", false))
	ok("set-section", "A section is not set as a whole.", set("behaviour.scenarios", false))
	ok("set-items", "Rate limits are set as entries, not as a value.", set("behaviour.rate_limits", false))
	ok("set-unknown", "A key schild.yaml does not have.", set("rules.crs.mode", false))
	ok("set-unknown-before-lock", "The key is checked before the lock.", set("rules.crs.mode", false, "rules"))
	bad("set-without-locked", "The locked paths are required, also when empty.", M{"op": "set", "path": state})
	bad("set-locked-form", "A locked path is a path.", set(state, false, "Rules.CRS"))

	// Sections 5 and 6: which list decides.
	decide := func(website bool, operator string, on ...string) M {
		m := M{"op": "decide", "website": website, "operator_ip": operator, "manual_block": false, "website_ip": false,
			"website_manual_block": false, "gateway_block": false, "website_block": false}
		for _, k := range on {
			m[k] = true
		}
		return m
	}
	ok("decide-nothing", "No list matches: the request goes on to the counters and the WAF.", decide(true, "none"))
	ok("decide-operator-ip", "An own IP of the operator comes first, also before a manual block.", decide(true, "no_block", "manual_block", "website_manual_block", "gateway_block", "website_block"))
	ok("decide-operator-bypass", "Only an entry of the operator may skip the WAF.", decide(true, "bypass_waf", "gateway_block"))
	ok("decide-manual-block", "A manual block of the gateway comes before an own IP of the website.", decide(true, "none", "manual_block", "website_ip"))
	ok("decide-website-ip", "An own IP of the website comes before a manual block of its website and before automatic blocks; the WAF still evaluates.", decide(true, "none", "website_ip", "website_manual_block", "gateway_block", "website_block"))
	ok("decide-website-ip-alone", "An own IP of the website: not counted, passes own_networks of its website.", decide(true, "none", "website_ip"))
	ok("decide-website-manual-block", "A manual block of the website.", decide(true, "none", "website_manual_block", "gateway_block", "website_block"))
	ok("decide-gateway-block", "An automatic block of the gateway comes before one of the website.", decide(true, "none", "gateway_block", "website_block"))
	ok("decide-website-block", "An automatic block of the website.", decide(true, "none", "website_block"))
	ok("decide-no-website", "A request without a website: the lists of the operator only.", decide(false, "none"))
	ok("decide-no-website-operator-ip", "An own IP of the operator holds without a website.", decide(false, "no_block", "gateway_block"))
	ok("decide-no-website-manual", "A manual block of the gateway holds without a website.", decide(false, "none", "manual_block", "gateway_block"))
	ok("decide-no-website-block", "An automatic block of the gateway holds without a website.", decide(false, "none", "gateway_block"))
	bad("decide-website-ip-without-website", "Without a website no entry of a website matches.", decide(false, "none", "website_ip"))
	bad("decide-website-block-without-website", "Nor a block of a website.", decide(false, "none", "website_block"))
	bad("decide-website-manual-without-website", "Nor a manual block of a website.", decide(false, "none", "website_manual_block"))
	bad("decide-level", "An own IP has the level no_block or bypass_waf.", decide(true, "trusted"))
	wide := decide(true, "none")
	wide["website_ip"] = "bypass_waf"
	bad("decide-website-level", "An entry of a website has no level: it never skips the WAF.", wide)
	short := decide(true, "none")
	delete(short, "gateway_block")
	bad("decide-missing", "Every list is named.", short)
	bad("op-unknown", "An op outside the four.", M{"op": "inherit", "path": state})
	bad("op-mixed", "Fields of another op.", M{"op": "scope", "path": state, "locked": L{}})
}

// genWebsiteScopeSettings: the block websites of schild.yaml (D110, MVP-34,
// website-scope.md section 3), with the first key the gateway serves: the
// state of a rule repository. Appended after the first website-scope
// vectors so they keep their numbers.
func genWebsiteScopeSettings(g *gen) {
	ctx := vectors.Context{}
	type M = map[string]any
	config := func(valid bool, name, desc string, websites any) {
		x := siteConfig()
		x["websites"] = websites
		var code contract.Code
		if !valid {
			code = contract.CodeSchema
		}
		g.add("config/schild", name, valid, code, desc, ctx, mustJSON(x), x)
	}
	state := func(s string) M { return M{"rules": M{"crs": M{"state": s}}} }
	config(true, "websites-rule-state", "D110: one website only detects with the CRS.", M{"shop.example": state("detect")})
	config(true, "websites-every-repository", "D110: a state per repository.", M{"shop.example": M{"rules": M{"crs": M{"state": "block"}, "crowdsec": M{"state": "off"}, "local": M{"state": "detect"}}}})
	config(true, "websites-ids", "D110: the ids websites have: a wildcard, an IPv6 address, the one website of the proxy mode, every host.", M{"_.kunden.example": state("detect"), "ipv6-2001-db8--1": state("off"), "default": state("block"), "_any": state("detect")})
	config(true, "websites-nothing-set", "D110: a website without a key, and no website at all.", M{"shop.example": M{}})
	config(true, "websites-empty", "D110: the block may be empty.", M{})
	config(false, "websites-gateway-key", "D110: the paranoia level is a key of the gateway.", M{"shop.example": M{"rules": M{"crs": M{"paranoia_level": 2}}}})
	config(false, "websites-key-not-served", "D110: a key of scope website that this version does not serve for a website.", M{"shop.example": M{"rules": M{"crs": M{"inbound_anomaly_threshold": 10}}}})
	config(false, "websites-unknown-section", "D110: no section of the gateway.", M{"shop.example": M{"retention": M{"events_days": 7}}})
	config(false, "websites-state", "D110: off, detect or block.", M{"shop.example": state("observe")})
	config(false, "websites-id-upper-case", "D110: a website id is in lower case.", M{"Shop.Example": state("detect")})
	config(false, "websites-id-empty", "D110: and not empty.", M{"": state("detect")})
	config(false, "websites-list", "D110: websites are named by their id, not listed.", []any{state("detect")})

	const c = "website-scope"
	scope := func(name, desc string, m M) {
		res, err := websites.RunScopeVector(mustJSON(m))
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.addResult(c, name, true, "", desc, ctx, mustJSON(m), m, res)
	}
	scope("scope-websites", "The block websites of schild.yaml holds the values of single websites.", M{"op": "scope", "path": "websites"})
	scope("set-below-websites", "A website value is named by its path in the settings of the gateway, never by a path below websites.", M{"op": "set", "path": "websites.shop.rules.crs.state", "locked": []any{}})
	if _, err := websites.RunScopeVector(mustJSON(M{"op": "scope", "path": "websites.shop.rules.crs.state"})); contract.CodeOf(err) != contract.CodeSchema {
		panic(fmt.Sprintf("scope-below-websites: %v", err))
	}
	g.add(c, "scope-below-websites", false, contract.CodeSchema, "A key below websites has no scope of its own: its scope is the one of its path in the settings of the gateway.", ctx,
		mustJSON(M{"op": "scope", "path": "websites.shop.rules.crs.state"}), M{"op": "scope", "path": "websites.shop.rules.crs.state"})
}
