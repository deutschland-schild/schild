//go:build !release

package main

import (
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// v0.4 (MVP-17): behaviour across requests and rate limits. Appended after
// the v0.3 vectors so that every earlier vector keeps its number.

// genSiteConfigV04 keeps the numbers of the vectors of the section behaviour: the
// settings lie with the module of the gateway, and its tests have the cases.
func genSiteConfigV04(g *gen) { g.retireAll("config/schild", 5, 12) }

func genEventsV04(g *gen) {
	const c = "events"
	ctx := vectors.Context{}
	add := func(valid bool, code contract.Code, name, desc string, e map[string]any) {
		g.add(c, name, valid, code, desc, ctx, mustJSON(e), e)
	}
	cl := func() map[string]any { return reqData("x")["client"].(map[string]any) }
	blockData := func() map[string]any {
		return map[string]any{"scenario": "login_bruteforce", "scope": "client", "client": cl(), "key_bits": 32, "host": "verein.example", "route": "/wp-login.php", "preset": "wordpress",
			"count": 6, "threshold": 5, "window_s": 60, "mode": "block", "action": "block", "would_action": "block", "level": 1, "duration_s": 900, "until": ts(15 * time.Minute), "incident": "K7QM-4XWD"}
	}
	add(true, "", "behaviour-block", "v0.4: login brute force blocked for 15 minutes (first step of the ladder).", cloudEvent("schild.behaviour.triggered.v1", "beh-block", blockData()))
	d := blockData()
	d["client"].(map[string]any)["ip"] = "2001:db8:1:2::17"
	d["key_bits"] = 64
	d["mode"], d["action"], d["would_action"], d["reason"] = "observe", "observe", "challenge", "net_class"
	d["client"].(map[string]any)["geo"].(map[string]any)["net_class"] = "mobile"
	delete(d, "level")
	delete(d, "duration_s")
	delete(d, "until")
	delete(d, "incident")
	add(true, "", "behaviour-observe-mobile", "v0.4: mobile address, IPv6 /64 key: at most challenge, here observed.", cloudEvent("schild.behaviour.triggered.v1", "beh-mobile", d))
	add(true, "", "behaviour-site-scope", "v0.4: credential stuffing across the whole site from a pool of addresses, no client.", cloudEvent("schild.behaviour.triggered.v1", "beh-site",
		map[string]any{"scenario": "credential_stuffing", "scope": "site", "host": "verein.example", "route": "/wp-login.php", "count": 412, "threshold": 50, "window_s": 600, "mode": "block", "action": "observe", "reason": "site_scope"}))
	rl := func() map[string]any {
		return map[string]any{"limit_id": "preset-wordpress-login", "source": "preset", "route": "/wp-login.php", "methods": []string{"POST"}, "host": "verein.example", "path": "/wp-login.php",
			"client": cl(), "key_bits": 32, "limit": 10, "per_s": 60, "burst": 10, "count": 14, "mode": "block", "action": "block", "retry_after_s": 6}
	}
	add(true, "", "ratelimit-block", "v0.4: requests over a preset limit answered with 429.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-block", rl()))
	r := rl()
	r["mode"], r["action"], r["source"], r["limit_id"] = "observe", "observe", "dashboard", "contact-form"
	delete(r, "retry_after_s")
	add(true, "", "ratelimit-observe", "v0.4: own limit in observe (\"hätte begrenzt\").", cloudEvent("schild.ratelimit.exceeded.v1", "rl-observe", r))

	d = blockData()
	delete(d, "until")
	add(false, contract.CodeSchema, "behaviour-block-without-until", "v0.4: every block expires by itself.", cloudEvent("schild.behaviour.triggered.v1", "beh-nountil", d))
	d = blockData()
	d["duration_s"] = 172800
	add(false, contract.CodeSchema, "behaviour-block-over-cap", "v0.4: blocks are capped at 24 h.", cloudEvent("schild.behaviour.triggered.v1", "beh-cap", d))
	d = blockData()
	d["user_name"] = "admin"
	add(false, contract.CodeSchema, "behaviour-user-name", "v0.4: user names are never stored (not even hashed).", cloudEvent("schild.behaviour.triggered.v1", "beh-user", d))
	d = blockData()
	d["scope"] = "site"
	add(false, contract.CodeSchema, "behaviour-site-with-client", "v0.4: a site-wide hit names no client.", cloudEvent("schild.behaviour.triggered.v1", "beh-siteclient", d))
	d = blockData()
	d["scenario"] = "ssh_bruteforce"
	add(false, contract.CodeSchema, "behaviour-unknown-scenario", "v0.4: fixed scenarios only.", cloudEvent("schild.behaviour.triggered.v1", "beh-unknown", d))
	d = blockData()
	d["key_bits"] = 16
	add(false, contract.CodeSchema, "behaviour-key-too-coarse", "v0.4: client keys are never coarser than /24.", cloudEvent("schild.behaviour.triggered.v1", "beh-bits", d))
	r = rl()
	r["body"] = "log=admin&pwd=secret"
	add(false, contract.CodeSchema, "ratelimit-body", "v0.4: no request body in a rate limit record.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-body", r))
	r = rl()
	r["action"] = "challenge"
	add(false, contract.CodeSchema, "ratelimit-challenge", "v0.4: rate limits observe or block.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-challenge", r))
	r = rl()
	delete(r, "client")
	add(false, contract.CodeSchema, "ratelimit-without-client", "v0.4: a limit is always per client key.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-noclient", r))
	r = rl()
	r["count"] = 0
	add(false, contract.CodeSchema, "ratelimit-count-zero", "v0.4: only written when a request went over the limit.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-zero", r))
}
