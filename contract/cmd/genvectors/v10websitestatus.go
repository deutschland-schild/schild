//go:build !release

package main

import (
	"fmt"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/vectors"
	"github.com/deutschland-schild/schild/contract/websites"
)

// genWebsiteStatusCRS: the status of a website that sets the state of the
// CRS for itself (D110, MVP-34). Appended last, so every earlier vector
// keeps its number.
func genWebsiteStatusCRS(g *gen) {
	const c = "website-status"
	ctx := vectors.Context{}
	type M = map[string]any
	traffic := M{"requests": 12000, "forwarded": 11900, "fail_closed": 0, "upstream_errors": 3, "upstream_timeouts": 0, "status_5xx": 4}
	in := func(crs, baseline string, hints ...any) M {
		if hints == nil {
			hints = []any{}
		}
		m := M{"protection": "protected", "tracked": true, "monitoring": true, "traffic": traffic,
			"servers": []any{M{"node": "web-1", "state": "ok", "baseline_protection": baseline, "hints": hints}}}
		if crs != "" {
			m["crs_state"] = crs
		}
		return m
	}
	ok := func(name, desc string, m M) {
		res, err := websites.RunStatusVector(mustJSON(m))
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		g.addResult(c, name, true, "", desc, ctx, mustJSON(m), m, res)
	}
	ok("crs-off-for-the-website", "D110: the website has the CRS off for itself: attention, with the reason crs_off and no node.", in("off", "active"))
	ok("crs-detect-for-the-website", "D110: the website only detects with the CRS: attention, crs_detect.", in("detect", "active"))
	ok("crs-block-for-the-website", "D110: the website blocks with the CRS, as the gateway does or against a gateway that only detects: no reason.", in("block", "active"))
	ok("crs-off-and-server-degraded", "D110: the reason of the website comes before a degraded baseline protection of its server, which has another cause here.", in("off", "degraded"))
	ok("crs-detect-and-hints", "D110: before the hints of the website and of the server.", func() M {
		m := in("detect", "active", M{"code": "disk_full_soon", "level": "warning", "object": "/"})
		m["site_hints"] = []any{M{"code": "upstream_slow", "level": "warning"}}
		return m
	}())
	ok("crs-off-and-disrupted", "D110: a disrupted website names what disrupts it first.", func() M {
		m := in("off", "active")
		m["traffic"] = M{"requests": 1000, "forwarded": 1000, "fail_closed": 0, "upstream_errors": 400, "upstream_timeouts": 0, "status_5xx": 0}
		return m
	}())
	ok("crs-off-without-numbers", "D110: without numbers the reason still stands: attention, not unknown.", func() M {
		m := in("off", "active")
		delete(m, "traffic")
		return m
	}())
	ok("crs-off-unprotected", "D110: a website schild does not see stays unknown.", func() M {
		m := in("off", "active")
		m["protection"] = "unprotected"
		return m
	}())
	bad := in("observe", "active")
	if _, err := websites.RunStatusVector(mustJSON(bad)); contract.CodeOf(err) != contract.CodeSchema {
		panic(fmt.Sprintf("crs-state-unknown: %v", err))
	}
	g.add(c, "crs-state-unknown", false, contract.CodeSchema, "D110: off, detect or block.", ctx, mustJSON(bad), bad)
}
