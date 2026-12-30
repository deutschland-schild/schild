package internal

import (
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// judgesRequests is what the answers to a request ask: EngineForHotPath. The engine knows no HTTP
// and reads no body. What it judges a request by is taken from the request here, and the pages
// for a client it stops are written here.
type judgesRequests interface {
	// Check looks for a block of the client, and takes the request into the rate limits.
	Check(r *behaviour_engine.Request) (block behaviour.Block, blocked bool, hit behaviour_engine.RateLimitHit)
	// ResolveLogin says whether r is a login attempt of a known application, and returns the
	// fields that can carry the user name. form is called at most once.
	ResolveLogin(r *behaviour_engine.Request, form func() behaviour_engine.Form) (userFields []string)
	// AccountWait is the wait of an account under attack.
	AccountWait(r *behaviour_engine.Request, userHash uint64) behaviour_engine.RateLimitHit
	// ShapeBlocked: a wave of requests of this shape runs.
	ShapeBlocked(shape string, at time.Time) (incident decisions.Incident, blocked bool)
	// Observe counts r at its end, and may block the client from then on.
	Observe(r *behaviour_engine.Request, outcome behaviour_engine.Outcome)

	// JA4Header is the header with the fingerprint of a trusted TLS terminator, "" for none.
	JA4Header() string
	// FingerprintID and HashUser hash with a key of this process, so that neither a
	// fingerprint nor a user name is kept.
	FingerprintID(kind, raw string) string
	HashUser(name string) uint64
	// IsFalseBot: userAgent names a bot whose addresses do not include client.
	IsFalseBot(userAgent string, client netip.Addr) bool
}

func (m *BehaviourService) Answer(r *http.Request, facts hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	return m.forHotPath.Answer(r, facts)
}

func (e *EngineForHotPath) Answer(r *http.Request, facts hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	return answerWatched(e, r, facts)
}

func answerWatched(engine judgesRequests, r *http.Request, facts hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	w := &watchedRequest{engine: engine, own: facts.FromOwnAddress()}
	readRequest(engine, &w.Request, r, facts)
	block, blocked, hit := engine.Check(&w.Request)
	switch {
	case blocked:
		return w, w.paused(block)
	case hit.Stops():
		return w, w.tooMany(hit)
	case hit.Observed:
		return w, hot_path.StageResult{Outcome: hot_path.WouldHaveBlocked}
	}
	return w, hot_path.StageResult{}
}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

func readRequest(engine judgesRequests, q *behaviour_engine.Request, r *http.Request, facts hot_path.RequestFacts) {
	client := facts.Client.Unmap()
	method := strings.ToUpper(r.Method)
	if !methodRe.MatchString(method) {
		method = "OTHER"
	}
	own, ofWebsite := facts.FromOwnAddress(), facts.Allowlist.OfWebsite
	q.Time, q.Received, q.IP = facts.Start, facts.Start, client
	q.Allowlisted, q.WebsiteAllowlisted = own && !ofWebsite, own && ofWebsite
	q.TrustedProxy, q.BotImpersonator = facts.ClientIsProxy, engine.IsFalseBot(r.UserAgent(), client)
	q.Client = events.Client{IP: client.String(), Attribution: facts.ClientAttribution, Allowlisted: own, Geo: events.Geo(facts.Geo)}
	q.Client.Geo.City, q.Client.Geo.ASOrg = trim(facts.Geo.City, 128), trim(facts.Geo.ASOrg, 256)
	q.Method, q.Host, q.Path, q.RawQuery, q.UserAgent = method, r.Host, r.URL.Path, r.URL.RawQuery, r.UserAgent()
	fingerprint(engine, q, r, facts.PeerIsProxy)
}

func trim(s string, n int) string { return s[:min(len(s), n)] }

// watchedRequest is the one object of a request, so that the later calls of the hot path
// allocate little.
type watchedRequest struct {
	behaviour_engine.Request
	engine  judgesRequests
	outcome behaviour_engine.Outcome
	own     bool // no rule and no wait stops an own address
}

func (w *watchedRequest) AnswerInspected(r *http.Request, inspected hot_path.InspectedRequest) hot_path.StageResult {
	// FEAT-06 shape_block: a malicious request shape seen from many
	// senders is stopped for any sender while its wave runs.
	if len(inspected.CountedRules) > 0 && !w.own {
		w.outcome.ShapeRules = sortedUnique(inspected.CountedRules)
		w.outcome.Shape = requestShapeSig(r, inspected.Parameters, w.outcome.ShapeRules)
		if incident, ok := w.engine.ShapeBlocked(w.outcome.Shape, w.Time); ok {
			return w.blocked(behaviour_engine.ShapeSource, incident)
		}
	}
	fields := w.engine.ResolveLogin(&w.Request, func() behaviour_engine.Form { return loginForm(r, inspected.Body) })
	if len(fields) == 0 {
		return hot_path.StageResult{}
	}
	w.outcome.UserHash, w.outcome.HasUser = loginUserHash(r, inspected.Body, fields, w.engine.HashUser)
	if w.outcome.HasUser && !w.own {
		// FEAT-06 account_slowdown: an attacked account waits, never locks.
		if hit := w.engine.AccountWait(&w.Request, w.outcome.UserHash); hit.Stops() {
			return w.tooMany(hit)
		}
	}
	return hot_path.StageResult{}
}

func (w *watchedRequest) Finished(request hot_path.FinishedRequest) {
	w.Time = request.Facts.Start.Add(request.Duration)
	w.outcome.Forwarded, w.outcome.WAFRules = request.Forwarded, request.WAFCountedRules
	if request.Forwarded {
		// Status, redirect target and cookie names only (login failure
		// patterns of the presets); never a body or a cookie value.
		w.outcome.Response = behaviour_engine.Response{Status: request.Status, Location: request.ResponseHeader.Get("Location"), CookieNames: cookieNames(request.ResponseHeader)}
	}
	w.engine.Observe(&w.Request, w.outcome)
}

// blocked refuses this request, paused every request of the client until the block ends.
func (w *watchedRequest) blocked(source decisions.Source, incident decisions.Incident) hot_path.StageResult {
	return refused(source, incident, func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.Write(rw, r, http.StatusForbidden, incident, w.Received)
		return http.StatusForbidden
	})
}

func (w *watchedRequest) paused(block behaviour.Block) hot_path.StageResult {
	incident, until := block.Incident, block.Until
	return refused(block.Source, incident, func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.WritePaused(rw, r, incident, until, w.Received)
		return http.StatusForbidden
	})
}

// tooMany answers with Retry-After; an API client gets problem details.
func (w *watchedRequest) tooMany(hit behaviour_engine.RateLimitHit) hot_path.StageResult {
	seconds := behaviour_engine.RetryAfterSeconds(hit.RetryAfter)
	return refused(decisions.RateLimit(hit.LimitID), decisions.Incident{}, func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.WriteRateLimited(rw, r, seconds, w.Received)
		return http.StatusTooManyRequests
	})
}

func refused(source decisions.Source, incident decisions.Incident, write func(http.ResponseWriter, *http.Request) int) hot_path.StageResult {
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{source}, Incident: incident, Write: write}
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

var (
	_ judgesRequests          = (*EngineForHotPath)(nil)
	_ hot_path.WatchedRequest = (*watchedRequest)(nil)
)
