package for_hot_path

import (
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
	"github.com/deutschland-schild/schild/gateway/internal/lib/pathtpl"
)

// behaviourStage stands between the hot path and the engine. The engine knows no HTTP and
// reads no body: what it judges a request by is taken from the request here, and the pages
// for a client it stops are written here.
type behaviourStage struct {
	behaviour behaviour.CalledFromHotPath
}

func NewBehaviourStage(b behaviour.CalledFromHotPath) hot_path.BehaviourStage {
	return &behaviourStage{behaviour: b}
}

func (s *behaviourStage) Answer(r *http.Request, facts hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	w := &watchedRequest{behaviour: s.behaviour, own: facts.FromOwnAddress()}
	s.read(&w.ClientRequest, r, facts)
	block, blocked, hit := s.behaviour.Check(&w.ClientRequest)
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

func (s *behaviourStage) read(q *behaviour.ClientRequest, r *http.Request, facts hot_path.RequestFacts) {
	client := facts.Client.Unmap()
	method := strings.ToUpper(r.Method)
	if !methodRe.MatchString(method) {
		method = "OTHER"
	}
	own, ofWebsite := facts.FromOwnAddress(), facts.Allowlist.OfWebsite
	q.Time, q.Received, q.IP = facts.Start, facts.Start, client
	q.Allowlisted, q.WebsiteAllowlisted = own && !ofWebsite, own && ofWebsite
	q.TrustedProxy, q.BotImpersonator = facts.ClientIsProxy, s.behaviour.IsFalseBot(r.UserAgent(), client)
	q.Client = events.Client{IP: client.String(), Attribution: facts.ClientAttribution, Allowlisted: own, Geo: events.Geo(facts.Geo)}
	q.Client.Geo.City, q.Client.Geo.ASOrg = trim(facts.Geo.City, 128), trim(facts.Geo.ASOrg, 256)
	q.Method, q.Host, q.Path, q.RawQuery, q.UserAgent = method, r.Host, r.URL.Path, r.URL.RawQuery, r.UserAgent()
	s.fingerprint(q, r, facts.PeerIsProxy)
}

func trim(s string, n int) string { return s[:min(len(s), n)] }

// watchedRequest is the one object of a request, so that the later calls of the hot path
// allocate little.
type watchedRequest struct {
	behaviour.ClientRequest
	behaviour behaviour.CalledFromHotPath
	outcome   behaviour.RequestOutcome
	own       bool // no rule and no wait stops an own address
}

func (w *watchedRequest) AnswerInspected(r *http.Request, inspected hot_path.InspectedRequest) hot_path.StageResult {
	// FEAT-06 shape_block: a malicious request shape seen from many
	// senders is stopped for any sender while its wave runs.
	if len(inspected.CountedRules) > 0 && !w.own {
		w.outcome.ShapeRules = sortedUnique(inspected.CountedRules)
		w.outcome.Shape = requestShapeSig(r, inspected.Parameters, w.outcome.ShapeRules)
		if incident, ok := w.behaviour.ShapeBlocked(w.outcome.Shape, w.Time); ok {
			return w.blocked(behaviour.ShapeSource, incident)
		}
	}
	fields := w.behaviour.ResolveLogin(&w.ClientRequest, func() behaviour.LoginForm { return loginForm(r, inspected.Body) })
	if len(fields) == 0 {
		return hot_path.StageResult{}
	}
	w.outcome.UserHash, w.outcome.HasUser = loginUserHash(r, inspected.Body, fields, w.behaviour.HashUser)
	if w.outcome.HasUser && !w.own {
		// FEAT-06 account_slowdown: an attacked account waits, never locks.
		if hit := w.behaviour.AccountWait(&w.ClientRequest, w.outcome.UserHash); hit.Stops() {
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
		w.outcome.Response = behaviour.WebsiteResponse{Status: request.Status, Location: request.ResponseHeader.Get("Location"), CookieNames: cookieNames(request.ResponseHeader)}
	}
	w.behaviour.Observe(&w.ClientRequest, w.outcome)
}

// blocked refuses this request, paused every request of the client until the block ends.
func (w *watchedRequest) blocked(source, incident string) hot_path.StageResult {
	return refused(source, incident, func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.Write(rw, r, http.StatusForbidden, incident, w.Received)
		return http.StatusForbidden
	})
}

func (w *watchedRequest) paused(block behaviour.Block) hot_path.StageResult {
	incident, until := block.Incident, block.Until
	return refused(block.Source(), incident, func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.WritePaused(rw, r, incident, until, w.Received)
		return http.StatusForbidden
	})
}

// tooMany answers with Retry-After; an API client gets problem details.
func (w *watchedRequest) tooMany(hit behaviour.RateLimitHit) hot_path.StageResult {
	seconds := behaviour.RetryAfterSeconds(hit.RetryAfter)
	return refused("ratelimit:"+hit.LimitID, "", func(rw http.ResponseWriter, r *http.Request) int {
		blockpage.WriteRateLimited(rw, r, seconds, w.Received)
		return http.StatusTooManyRequests
	})
}

func refused(source, incident string, write func(http.ResponseWriter, *http.Request) int) hot_path.StageResult {
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []string{source}, Incident: incident, Write: write}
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
