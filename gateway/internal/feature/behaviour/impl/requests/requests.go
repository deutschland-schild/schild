// Package requests stands between the gate and the behaviour engine. The engine
// knows no HTTP and reads no body: what it judges a request by is taken from the
// request here, and the pages for a client it stops are written here. It runs in
// the path of every request, so it never touches the store.
package requests

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// Checker checks a request before the WAF: the blocks for one website, then the engine.
type Checker struct {
	Engine        *behaviour_engine.Engine
	WebsiteBlocks *behaviour_engine.PersistentWebsiteBlocksState
	// Released may be nil: then no client is.
	Released modules.ReleasedClients
}

// watched is the one object of a request, so that the three calls of the gate
// allocate no more than the first.
type watched struct {
	behaviour_engine.Request
	engine  *behaviour_engine.Engine
	outcome behaviour_engine.Outcome
	own     bool // no rule and no wait stops an own address
	over    bool
	// refusal is what the gate gets when the request is stopped, until and wait
	// are what its page says.
	refusal modules.Refusal
	until   time.Time
	wait    time.Duration
}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

func (p *Checker) Check(r *http.Request, q behaviour.BehaviourRequest) (behaviour.WatchedRequest, *modules.Refusal) {
	if !q.Own {
		if reason := p.WebsiteBlocks.Match(q.Website, q.Client, q.Time); reason != "" {
			w := &watched{Request: behaviour_engine.Request{Received: q.Time}}
			return nil, w.refuse(reason, "", w.writeBlocked)
		}
	}
	w := &watched{engine: p.Engine, own: q.Own}
	p.fill(&w.Request, r, q)
	block, blocked, hit := p.Engine.Check(&w.Request)
	switch {
	case blocked:
		w.until = block.Until
		return nil, w.refuse(behaviour.BlockSource(block.Scenario), block.Incident, w.writePaused)
	case hit.Stops():
		return nil, w.tooMany(hit)
	}
	w.over = hit.Observed
	return w, nil
}

func (w *watched) refuse(reason, incident string, write func(http.ResponseWriter, *http.Request) int) *modules.Refusal {
	w.refusal = modules.Refusal{Reason: reason, Incident: incident, Write: write}
	return &w.refusal
}

func (w *watched) tooMany(hit behaviour_engine.RateLimitHit) *modules.Refusal {
	w.wait = hit.RetryAfter
	return w.refuse("ratelimit:"+hit.LimitID, "", w.writeTooMany)
}

// writeBlocked writes the page of a blocked request, writePaused that of a
// blocked client, which names the end of the block.
func (w *watched) writeBlocked(rw http.ResponseWriter, r *http.Request) int {
	blockpage.Write(rw, r, http.StatusForbidden, w.refusal.Incident, w.Received)
	return http.StatusForbidden
}

func (w *watched) writePaused(rw http.ResponseWriter, r *http.Request) int {
	blockpage.WritePaused(rw, r, w.refusal.Incident, w.until, w.Received)
	return http.StatusForbidden
}

// writeTooMany answers with Retry-After; an API client gets problem details.
func (w *watched) writeTooMany(rw http.ResponseWriter, r *http.Request) int {
	blockpage.WriteRateLimited(rw, r, behaviour_engine.RetryAfterSeconds(w.wait), w.Received)
	return http.StatusTooManyRequests
}

func (p *Checker) fill(b *behaviour_engine.Request, r *http.Request, q behaviour.BehaviourRequest) {
	ip := q.Client.Unmap()
	method := strings.ToUpper(r.Method)
	if !methodRe.MatchString(method) {
		method = "OTHER"
	}
	b.Time, b.Received, b.IP, b.Released = q.Time, q.Time, ip, p.Released
	b.Allowlisted, b.WebsiteAllowlisted = q.Own && !q.OwnOfWebsite, q.Own && q.OwnOfWebsite
	b.TrustedProxy, b.BotImpersonator = q.ClientIsProxy, q.FalseBot
	b.Client = events.Client{IP: ip.String(), Attribution: q.Attribution, Allowlisted: q.Own,
		Geo: events.Geo{Country: q.Geo.Country, City: trim(q.Geo.City, 128), ASN: q.Geo.ASN, ASOrg: trim(q.Geo.ASOrg, 256), NetClass: q.Geo.NetClass}}
	b.Method, b.Host, b.Path, b.RawQuery, b.UserAgent = method, r.Host, r.URL.Path, r.URL.RawQuery, r.UserAgent()
	p.fingerprint(b, r, q.PeerIsProxy)
}

// fingerprint fills the FEAT-06 (distributed waves) fields: JA4 only from the configured header
// of a trusted TLS terminator (concept 24 section 10), else the low-entropy
// header set; stage-0 inconsistency; the names of the cookies sent.
func (p *Checker) fingerprint(b *behaviour_engine.Request, r *http.Request, trusted bool) {
	if h := p.Engine.JA4Header(); h != "" && trusted {
		if v := r.Header.Get(h); behaviour_engine.ValidJA4(v) {
			b.Fingerprint, b.FPKind, b.StrongFP = behaviour_engine.FingerprintID(behaviour_engine.FPJA4, v), behaviour_engine.FPJA4, true
		}
	}
	if b.Fingerprint == "" {
		b.Fingerprint, b.FPKind = behaviour_engine.FingerprintID(behaviour_engine.FPHeaders, behaviour_engine.HeaderFingerprint(r.Proto, r.Header)), behaviour_engine.FPHeaders
	}
	https := r.TLS != nil || (trusted && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
	b.Inconsistent = behaviour_engine.Inconsistent(r.UserAgent(), r.Header, https)
	for _, c := range r.Cookies() {
		if len(b.CookieNames) >= 16 {
			break
		}
		b.CookieNames = append(b.CookieNames, c.Name)
	}
}

func (w *watched) OverObservedLimit() bool { return w.over }

func (w *watched) Inspected(r *http.Request, found behaviour.Inspection) *modules.Refusal {
	// FEAT-06 shape_block: a malicious request shape seen from many
	// senders is stopped for any sender while its wave runs.
	if len(found.Rules) > 0 && !w.own {
		w.outcome.ShapeRules = sortedUnique(found.Rules)
		w.outcome.Shape = requestShapeSig(r, found.Params, w.outcome.ShapeRules)
		if incident, ok := w.engine.ShapeBlocked(w.outcome.Shape, w.Time); ok {
			return w.refuse(behaviour_engine.ShapeSource, incident, w.writeBlocked)
		}
	}
	fields := w.engine.ResolveLogin(&w.Request, func() behaviour_engine.Form { return loginForm(r, found.Body) })
	if len(fields) == 0 {
		return nil
	}
	w.outcome.UserHash, w.outcome.HasUser = loginUserHash(r, found.Body, fields)
	if w.outcome.HasUser && !w.own {
		// FEAT-06 account_slowdown: an attacked account waits, never locks.
		if hit := w.engine.AccountWait(&w.Request, w.outcome.UserHash); hit.Stops() {
			return w.tooMany(hit)
		}
	}
	return nil
}

func (w *watched) Done(end behaviour.RequestEnd) {
	w.Time = end.Time
	w.outcome.Forwarded, w.outcome.WAFRules = end.Forwarded, end.Rules
	if end.Forwarded {
		// Status, redirect target and cookie names only (login failure
		// patterns of the presets); never a body or a cookie value.
		w.outcome.Response = behaviour_engine.Response{Status: end.Status, Location: end.Header.Get("Location"), CookieNames: cookieNames(end.Header)}
	}
	w.engine.Observe(&w.Request, w.outcome)
}

func sortedUnique(x []int) []int {
	x = slices.Clone(x)
	slices.Sort(x)
	x = slices.Compact(x)
	return x[:min(len(x), 32)]
}

// requestShapeSig is the request_sig of the signal shape (method, path
// template, parameter names, content type, rule ids); no values, no host.
func requestShapeSig(r *http.Request, params []string, rules []int) string {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		mt = ""
	}
	return msg.RequestSig(msg.RequestShape{Method: strings.ToUpper(r.Method), PathTemplate: pathtpl.Template(r.URL.EscapedPath()), ParamNames: params, ContentType: mt, RuleIDs: rules})
}

// cookieNames returns the names (never values) of cookies the app sets.
func cookieNames(h http.Header) []string {
	var out []string
	for _, c := range h.Values("Set-Cookie") {
		name, _, ok := strings.Cut(c, "=")
		if ok && len(out) < 16 {
			out = append(out, strings.TrimSpace(name))
		}
	}
	return out
}

// formHead is how much of a body is read for its form fields.
const formHead = 64 << 10

// loginForm is the body as the form PHP makes of it, for a login route
// whose meaning hangs on a body field (behaviour_engine.Form). Only two bodies are
// clear: none, and one urlencoded form that fits formHead under a single,
// well-formed Content-Type. Everything else is opaque, also a type PHP
// would not parse: which parser the backend picks for an odd header is not
// ours to guess.
func loginForm(r *http.Request, body func() (io.Reader, error)) behaviour_engine.Form {
	if body == nil {
		return behaviour_engine.Form{}
	}
	opaque := behaviour_engine.Form{Opaque: true}
	cts := r.Header.Values("Content-Type")
	if len(cts) != 1 {
		return opaque
	}
	if mt, _, err := mime.ParseMediaType(cts[0]); err != nil || mt != "application/x-www-form-urlencoded" {
		return opaque
	}
	rd, err := body()
	if err != nil || rd == nil {
		return opaque
	}
	head, err := io.ReadAll(io.LimitReader(rd, formHead+1))
	if err != nil || len(head) > formHead {
		return opaque
	}
	return behaviour_engine.Form{Fields: string(head)}
}

// loginUserHash reads the user name of a login attempt from the body the
// WAF already buffered and returns its keyed hash. Only the named fields
// are looked at (never the password field); the name is dropped right away
// and neither it nor the hash is stored (FEAT-05, concept 24).
func loginUserHash(r *http.Request, body func() (io.Reader, error), fields []string) (uint64, bool) {
	if body == nil {
		return 0, false
	}
	rd, err := body()
	if err != nil || rd == nil {
		return 0, false
	}
	head, _ := io.ReadAll(io.LimitReader(rd, formHead))
	if len(head) == 0 {
		return 0, false
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var get func(string) string
	switch {
	case mt == "application/x-www-form-urlencoded":
		// Not url.ParseQuery: it refuses the whole form for one ';' or one
		// bad escape in any field, and the attempt would count for no user.
		// Of a field sent twice the last value counts, as in PHP, which
		// every preset with a name runs on (and as json.Unmarshal below does
		// for a key sent twice): "log=a&log=victim" is an attempt on victim.
		form := string(head)
		get = func(k string) string {
			if vs := behaviour_engine.FormValues(form, k); len(vs) > 0 {
				return vs[len(vs)-1]
			}
			return ""
		}
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(head, &obj) != nil {
			return 0, false
		}
		get = func(k string) string {
			var s string
			if raw, ok := obj[k]; ok && json.Unmarshal(raw, &s) == nil {
				return s
			}
			return ""
		}
	default:
		return 0, false
	}
	for _, f := range fields {
		if v := get(f); v != "" && len(v) <= 256 {
			return behaviour_engine.HashUser(v), true
		}
	}
	return 0, false
}

func trim(s string, n int) string { return s[:min(len(s), n)] }

var _ behaviour.Behaviour = (*Checker)(nil)
