package behaviour

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// ---------------------------------------------------------------- rate limits

// Limit is a compiled rate limit.
type Limit struct {
	config.RateLimit
	Source string // preset | config | dashboard
	Preset string
	// Recommended is the mode a preset limit takes when none is configured
	// (FEAT-05); empty for own limits.
	Recommended string
	Query       string
	PerS        int
	rate        float64 // tokens per second
	re          *regexp.Regexp
	prefix      string // route "/x/**": everything below /x/, without a regexp
	statMatched string // stats name of the requests that fall under the limit
	method      map[string]bool
	site        string
	idx         uint16
}

// matches reports whether a request falls under the limit; canon is
// canonPath(p).
func (l *Limit) matches(method, host, p, canon, rawQuery string) bool {
	if l.Mode == config.BehaviourOff {
		return false
	}
	if len(l.method) > 0 && !l.method[method] {
		return false
	}
	if l.site != "" && l.site != host {
		return false
	}
	if l.prefix != "" {
		if !strings.HasPrefix(p, l.prefix) && (canon == "" || !strings.HasPrefix(canon, l.prefix)) {
			return false
		}
	} else if l.re != nil {
		if !l.re.MatchString(p) && (canon == "" || !l.re.MatchString(canon)) {
			return false
		}
	} else if !routeIs(l.Route, p, canon) {
		return false
	}
	if l.Query != "" && !hasQuery(rawQuery, l.Query) {
		return false
	}
	return true
}

func compileLimit(l *Limit) error {
	per, err := config.ParsePer(l.Per)
	if err != nil {
		return err
	}
	if l.Limit <= 0 {
		return fmt.Errorf("limit %d", l.Limit)
	}
	if l.Burst <= 0 {
		l.Burst = l.Limit
	}
	if l.Mode == "" {
		l.Mode = config.BehaviourObserve
	}
	l.PerS = int(per / time.Second)
	l.rate = float64(l.Limit) / per.Seconds()
	if base, ok := strings.CutSuffix(l.Route, "/**"); ok && !strings.Contains(base, "*") {
		// The common form "/api/**" is a prefix; the request path has no line
		// break, so this equals the regexp.
		l.prefix = base + "/"
	} else if strings.Contains(l.Route, "*") {
		l.re = routeRe(l.Route)
	}
	l.statMatched = "rlm:" + l.ID
	if len(l.Methods) > 0 {
		l.method = map[string]bool{}
		for _, m := range l.Methods {
			l.method[m] = true
		}
	}
	l.site = strings.ToLower(l.Site)
	return nil
}

// CompileLimit compiles a rate limit outside the engine (dry run).
func CompileLimit(r config.RateLimit) (*Limit, error) {
	l := &Limit{RateLimit: r}
	l.Mode = config.BehaviourObserve
	return l, compileLimit(l)
}

// Matches reports whether a request falls under the limit.
func (l *Limit) Matches(method, hostHeader, p, rawQuery string) bool {
	return l.matches(method, host(hostHeader), p, canonPath(p), rawQuery)
}

// DryRun replays requests (oldest first) through a fresh token bucket per
// client key and counts matching requests, requests over the limit and the
// client keys concerned. At most maxKeys keys are tracked.
func (l *Limit) DryRun(reqs func(yield func(t time.Time, ip netip.Addr, method, host, path string) bool)) (matching, over, clients int) {
	const maxKeys = 100000
	type tb struct {
		tokens float64
		last   time.Time
		over   bool
	}
	keys := map[Key]*tb{}
	reqs(func(t time.Time, ip netip.Addr, method, h, p string) bool {
		if !l.Matches(method, h, p, "") {
			return true
		}
		matching++
		k, _ := KeyOf(ip)
		if !k.IsValid() {
			return true
		}
		b := keys[k]
		if b == nil {
			if len(keys) >= maxKeys {
				return true
			}
			b = &tb{tokens: float64(l.Burst), last: t}
			keys[k] = b
		}
		b.tokens = min(float64(l.Burst), b.tokens+t.Sub(b.last).Seconds()*l.rate)
		b.last = t
		if b.tokens >= 1 {
			b.tokens--
			return true
		}
		over++
		if !b.over {
			b.over = true
			clients++
		}
		return true
	})
	return matching, over, clients
}

type bucketKey struct {
	key   Key
	limit uint16
}

type bucket struct {
	tokens    float64
	last      int64
	over      int
	lastEvent int64
}

type limitHit struct {
	l       *Limit
	count   int
	action  string
	reason  string
	retry   time.Duration
	observe bool
}

// limitTake is the outcome of taking one token of a limit for a client: took
// reports whether the request took a token, exceeded whether the bucket was
// empty and how many over-limit requests of the last minute are emitted.
type limitTake struct {
	took     bool
	exceeded bool
	retry    time.Duration
	emit     int
}

// takeLimit takes one token from the bucket of l for key at now. The bucket
// fills up to the burst; over-limit requests count towards the limit's
// once-a-minute event.
func (e *Engine) takeLimit(l *Limit, key Key, now int64) limitTake {
	var t limitTake
	e.buckets.with(bucketKey{key, l.idx}, true, func(b *bucket) {
		if b.last == 0 {
			b.tokens, b.last = float64(l.Burst), now
		}
		// Wall-clock time: a clock that steps back adds nothing, it never
		// takes tokens away.
		b.tokens = min(float64(l.Burst), b.tokens+float64(max(now-b.last, 0))/1e9*l.rate)
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			t.took = true
			return
		}
		t.exceeded = true
		t.retry = time.Duration((1 - b.tokens) / l.rate * 1e9)
		b.over++
		if now-b.lastEvent >= int64(time.Minute) {
			t.emit, b.over, b.lastEvent = b.over, 0, now
		}
	})
	return t
}

// limitExempt returns why a request over the limit is exempt from it
// ("" when it is not): allowlisted or trusted proxy, released, or a shared
// net class.
func (e *Engine) limitExempt(r *Request, id string) string {
	switch {
	case r.Allowlisted || r.TrustedProxy:
		return ReasonAllowlisted
	case r.except("ratelimit") || r.except("ratelimit:"+id):
		return ReasonReleased
	case SharedNetClass(r.Client.Geo.NetClass):
		return ReasonNetClass
	}
	return ""
}

// limitAction decides how a limit that the client exceeded acts: blocking
// only when the limit blocks, the check enforces it, the request is not
// exempt and the gateway does not observe; anything else is an observation.
func limitAction(l *Limit, enforce, observe bool, exempt string) (action string, blocked bool) {
	if l.Mode == config.BehaviourBlock && enforce && exempt == "" && !observe {
		return ActionBlock, true
	}
	return ActionObserve, false
}

// observeLimits takes one token from every matching limit. enforce=false
// (allowlisted or no key) only counts.
func (e *Engine) observeLimits(r *Request, key Key, bits int, enforce bool) Verdict {
	c := e.cfg.Load()
	if len(c.limits) == 0 || !key.IsValid() {
		return Verdict{}
	}
	h := host(r.Host)
	canon := canonPath(r.Path)
	now := r.Time.UnixNano()
	var v Verdict
	var hits []limitHit
	observed := false // an exceeded limit that was not enforced
	for _, l := range c.limits {
		if !l.matches(r.Method, h, r.Path, canon, r.RawQuery) {
			continue
		}
		e.stats.add(l.statMatched, r.Time, 1)
		t := e.takeLimit(l, key, now)
		// The other nodes of a group are told the requests that took a
		// token, as this node counts them: a refused request takes none.
		if t.took {
			if sh := e.share.Load(); sh != nil {
				sh.limit(key, l.ID)
			}
		}
		if !t.exceeded {
			continue
		}
		e.stats.add("rl:"+l.ID, r.Time, 1)
		e.stats.addDistinct("rlc:"+l.ID, r.Time, hashKey(key))
		exempt := e.limitExempt(r, l.ID)
		action, blocked := limitAction(l, enforce, c.observe, exempt)
		if blocked {
			if !v.RateLimited || t.retry > v.RetryAfter {
				v = Verdict{RateLimited: true, LimitID: l.ID, RetryAfter: t.retry}
			}
		} else {
			observed = true
		}
		if t.emit > 0 {
			hits = append(hits, limitHit{l: l, count: t.emit, action: action, reason: exempt, retry: t.retry, observe: c.observe})
		}
	}
	for _, h := range hits {
		e.emitLimit(r, bits, h)
	}
	if !v.RateLimited && observed {
		v.WouldRateLimit = true
	}
	return v
}

func (e *Engine) emitLimit(r *Request, bits int, h limitHit) {
	if e.Sink.Emit == nil {
		return
	}
	mode := ActionObserve
	if h.l.Mode == config.BehaviourBlock && !h.observe {
		mode = ActionBlock
	}
	d := events.RateLimitExceededData{LimitID: h.l.ID, Source: h.l.Source, Route: trim(h.l.Route, 256), Methods: h.l.Methods, Host: trim(r.Host, 253),
		Path: trim(redact.Path(r.Path), 512), Client: r.Client, KeyBits: bits, Limit: h.l.Limit, PerS: h.l.PerS, Burst: h.l.Burst,
		Count: h.count, Mode: mode, Action: h.action, Reason: h.reason}
	if h.action == ActionBlock {
		d.RetryAfterS = RetryAfterSeconds(h.retry)
	}
	e.Sink.Emit("", events.RateLimitExceeded, r.Time, d, eventlog.Index{IP: r.Client.IP, Country: r.Client.Geo.Country, ASN: r.Client.Geo.ASN,
		Method: r.Method, Host: d.Host, Path: d.Path, Outcome: h.action, Summary: "rate limit " + h.l.ID + " " + h.action})
}

// RetryAfterSeconds rounds up to whole seconds (at least 1).
func RetryAfterSeconds(d time.Duration) int {
	s := int((d + time.Second - 1) / time.Second)
	return min(max(s, 1), 86400)
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
