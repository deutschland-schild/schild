//go:build !release

package main

import (
	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// v0.4 addendum (initiator, 2026-10-28): the behaviour reason `learning`. Appended last so every
// earlier vector keeps its number.

func genV04Addendum(g *gen) {
	ctx := vectors.Context{}
	ev := func(valid bool, code contract.Code, name, desc string, e map[string]any) {
		g.add("events", name, valid, code, desc, ctx, mustJSON(e), e)
	}
	cl := func() map[string]any { return reqData("x")["client"].(map[string]any) }
	ev(true, "", "behaviour-learning", "v0.4 addendum: a scenario in block observes during the learning period, reason learning.", cloudEvent("schild.behaviour.triggered.v1", "beh-learning",
		map[string]any{"scenario": "path_probing", "scope": "client", "client": cl(), "key_bits": 32, "host": "verein.example", "route": "/", "count": 24, "threshold": 20, "window_s": 60,
			"mode": "block", "action": "detect", "would_action": "block", "reason": "learning"}))
	ev(false, contract.CodeSchema, "ratelimit-learning", "v0.4 addendum: rate limits act from day 0, never reason learning.", cloudEvent("schild.ratelimit.exceeded.v1", "rl-learning",
		map[string]any{"limit_id": "preset-wordpress-login", "source": "preset", "route": "/wp-login.php", "methods": []string{"POST"}, "host": "verein.example", "path": "/wp-login.php",
			"client": cl(), "key_bits": 32, "limit": 10, "window_s": 60, "burst": 10, "count": 14, "mode": "block", "action": "detect", "reason": "learning"}))
}
