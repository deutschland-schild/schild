package request_inspection

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// shapeOf is the shape of a request before its body is read.
func shapeOf(r *http.Request) Shape {
	return Shape{QueryArgs: hard_limits.QueryArgs(r.URL.RawQuery), QueryBytes: len(r.URL.RawQuery),
		TargetBytes: hard_limits.TargetBytes(r) + len(r.Host), Cookies: hard_limits.CookieCount(r)}
}

// costOf estimates one evaluation phase and keys it to the client.
func costOf(l EvalLimits, s Shape, facts hot_path.RequestFacts) Cost {
	c := l.Estimate(s)
	c.Client, c.Net = clientip.ClientKey(facts.Client), netKey(facts.Client)
	c.Shared = facts.Geo.NetClass == "cgnat" || facts.Geo.NetClass == "mobile"
	return c
}

// netKey is the /48 of an IPv6 address ("" otherwise). It cannot collide with
// clientip.ClientKey: that is a /64 or an IPv4 address.
func netKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ""
	}
	p, _ := ip.Prefix(48)
	return p.String()
}

// bodyBudget is the evaluation budget of a request: eval_timeout, plus
// BodyAllowance per KiB of body the rules read as text, at most MaxBudget
// (never less than eval_timeout). CRS cost grows with the text it reads
// (about 3 ms per KiB on the measurement machine), so with a fixed second a
// harmless 388 KB form was answered 503 every time (ADR-0014 re-measurement,
// finding 4). Such bodies run on the heavy slots within the memory budget,
// so the longer budget never takes slots from ordinary requests. A body the
// rules cannot finish within MaxBudget is answered 503 (waf_timeout) as
// before: never passed uninspected.
func bodyBudget(l EvalLimits, base time.Duration, s Shape) time.Duration {
	text := s.textBytes()
	if text <= 0 {
		return base
	}
	b := base + time.Duration(text>>10)*l.BodyAllowance
	return max(base, min(b, l.MaxBudget))
}
