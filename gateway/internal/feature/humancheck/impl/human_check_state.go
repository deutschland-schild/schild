package impl

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
)

// HumanCheckState decides about requests and takes the solutions. It outlives a reload of
// the config, so that a solution counts once: the service of the config before still
// answers requests, and a change through one is in force for both.
type HumanCheckState struct {
	// state
	current    atomic.Pointer[PersistentHumanCheckState]
	changeLock sync.Mutex // around changes of current and of schild.db
	loaded     bool       // HumanCheckService.Load has read schild.db

	served  atomic.Uint64
	passed  atomic.Uint64
	nojs    atomic.Uint64
	invalid atomic.Uint64

	spentSaltsLock sync.Mutex
	spentSalts     map[string]int64 // salt -> exp unix

	attemptsLock sync.Mutex
	attempts     map[string][]time.Time // by address prefix
}

// humanCheckDecision is what follows from the policy for one request.
type humanCheckDecision struct {
	result    hc.Result
	policy    hc.Policy
	prefix    string
	hadCookie bool
	host      string
	ipPrefix  string
}

const (
	maxSpentSalts           = 65536
	maxPrefixesWithAttempts = 16384
	attemptsWindow          = time.Minute
	maxAttemptsPerWindow    = 30
	minNoJSContinueAge      = 2 * time.Second
)

const sourcePrefix = "human_check:"

// NewHumanCheckState has keys of its own and no policy, until PutInForce brings those of
// schild.db.
func NewHumanCheckState() *HumanCheckState {
	state := &HumanCheckState{
		spentSalts: map[string]int64{},
		attempts:   map[string][]time.Time{},
	}
	state.current.Store(NewPersistentHumanCheckState(time.Now()))
	return state
}

// Endpoint takes the solution of the task: POST {prefix}verify, and {prefix}continue
// without JavaScript.
func (g *HumanCheckState) Endpoint(r *http.Request, q modules.GuardRequest) *modules.GuardAnswer {
	action, ok := g.endpointAction(r.URL.Path)
	if !ok {
		return nil
	}
	return &modules.GuardAnswer{Source: sourcePrefix + action, Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
		return g.answerEndpoint(w, r, q.Website, q.Client, action, q.Time)
	}}
}

// Challenge evaluates the website's browser verification / Under Attack policy
// (ADR-0017 v1_cut) and returns the "Kurze Prüfung" interstitial when needed. A
// request that passes loses the clearance cookie. Any internal error fails open
// so visitors are never locked out.
func (g *HumanCheckState) Challenge(r *http.Request, q humancheck.HumanCheckRequest) *modules.GuardAnswer {
	decision, active := g.decide(r, q)
	if !active {
		return nil
	}
	if decision.result.Answer == hc.AnswerPass {
		if decision.hadCookie {
			stripClearanceCookie(r)
		}
		return nil
	}
	page, ok := g.issueChallenge(r, decision, q.Website, q.Time)
	if !ok {
		return nil
	}
	status := decision.result.Status
	return &modules.GuardAnswer{Source: sourcePrefix + decision.result.Reason, Write: func(w http.ResponseWriter, r *http.Request) int {
		writeInterstitialPage(w, r, page)
		return status
	}}
}

// endpointAction is "verify" or "continue". ok is false for any other path.
func (g *HumanCheckState) endpointAction(path string) (action string, ok bool) {
	if g == nil {
		return "", false
	}
	inForce := g.current.Load()
	for _, prefix := range []string{inForce.Prefix, inForce.PrevPrefix} {
		if prefix == "" {
			continue
		}
		if path == prefix+"verify" {
			return "verify", true
		}
		if path == prefix+"continue" {
			return "continue", true
		}
	}
	return "", false
}

// answerEndpoint returns the status it wrote.
func (g *HumanCheckState) answerEndpoint(w http.ResponseWriter, r *http.Request, website string, clientIP netip.Addr, action string, now time.Time) int {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return http.StatusMethodNotAllowed
	}
	ipPrefix := hc.IPPrefix(clientIP)
	if !g.allowAttempt(ipPrefix, now) {
		g.invalid.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		return http.StatusTooManyRequests
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, hc.MaxEndpointBodyLen+1))
	if err != nil || len(body) > hc.MaxEndpointBodyLen {
		g.invalid.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}

	token, numStr, hasNum := parseVerifyBody(r.Header.Get("Content-Type"), body)
	if token == "" {
		g.invalid.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	checkPoW := action == "verify"
	number := 0
	if checkPoW {
		if !hasNum {
			g.invalid.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return http.StatusBadRequest
		}
		n, err := strconv.Atoi(strings.TrimSpace(numStr))
		if err != nil {
			g.invalid.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return http.StatusBadRequest
		}
		number = n
	}

	inForce := g.current.Load()
	host := requestHost(r, website)
	userAgent := r.Header.Get("User-Agent")
	payload, err := hc.VerifyChallenge(inForce.challengeKeys(), token, host, ipPrefix, userAgent, number, checkPoW, now)
	if err != nil {
		g.invalid.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	if !g.markSaltSpent(payload.Salt, payload.Exp, now) {
		g.invalid.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	if !checkPoW {
		// Under Attack requires the PoW check; reject direct continue submits.
		if e := inForce.Entries[website]; e != nil && e.Policy.UnderAttack.Active(now) {
			if e.Policy.UnderAttack.Scope == hc.UnderAttackAll ||
				(e.Policy.UnderAttack.Scope == hc.UnderAttackAdmin && hc.IsAdminPath(payload.Ret)) {
				g.invalid.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return http.StatusForbidden
			}
		}
		// Require a short minimum age on the PoW-free continue endpoint so
		// instant form-submitting bots are rejected; redirect back without a
		// cookie so a fast human simply reloads a fresh check instead of
		// hitting an error page.
		issuedAt := time.Unix(payload.Exp, 0).Add(-hc.MaxChallengeTTL)
		if now.Before(issuedAt.Add(minNoJSContinueAge)) {
			g.invalid.Add(1)
			http.Redirect(w, r, payload.Ret, http.StatusSeeOther)
			return http.StatusSeeOther
		}
	}

	kind := hc.ClearanceNoJS
	if checkPoW {
		kind = hc.ClearancePoW
		g.passed.Add(1)
	} else {
		g.nojs.Add(1)
	}
	ttl := time.Duration(hc.DefaultClearanceS) * time.Second
	if e := inForce.Entries[website]; e != nil {
		ttl = e.Policy.EffectiveTTL()
	}
	clearance := hc.ClearanceValue(inForce.ClearanceKey, host, kind, ipPrefix, userAgent, now.Add(ttl))
	http.SetCookie(w, &http.Cookie{
		Name:     hc.CookieName,
		Value:    clearance,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
	http.Redirect(w, r, payload.Ret, http.StatusSeeOther)
	return http.StatusSeeOther
}

// decide returns false when nothing asks for a check: neither the policy of the website nor
// a distributed attack.
func (g *HumanCheckState) decide(r *http.Request, q humancheck.HumanCheckRequest) (humanCheckDecision, bool) {
	website, now := q.Website, q.Time
	inForce := g.current.Load()
	stored := inForce.Entries[website]
	policy := hc.Policy{Website: website, Mode: hc.ModeOff}
	if stored != nil {
		policy = stored.Policy
	}
	if policy.Mode == hc.ModeOff && !policy.UnderAttack.Active(now) && !q.DistributedWave {
		return humanCheckDecision{}, false
	}

	host := requestHost(r, website)
	ipPrefix := hc.IPPrefix(q.Client)
	userAgent := r.Header.Get("User-Agent")
	rawCookie := ""
	if c, err := r.Cookie(hc.CookieName); err == nil {
		rawCookie = c.Value
	}
	clearance := hc.VerifyClearance(inForce.clearanceKeys(), rawCookie, host, ipPrefix, userAgent, now)
	result := hc.Decide(hc.Input{
		Policy:             policy,
		Method:             r.Method,
		Path:               r.URL.Path,
		Accept:             r.Header.Get("Accept"),
		SecFetchMode:       r.Header.Get("Sec-Fetch-Mode"),
		Allowlisted:        q.Own,
		GoodBot:            q.GoodBot,
		Clearance:          clearance,
		SharedScenarioHit:  q.SharedScenarioHit,
		AggressiveCrawlHit: q.AggressiveCrawlHit,
		DistributedWave:    q.DistributedWave,
		Now:                now,
	})
	return humanCheckDecision{
		result:    result,
		policy:    policy,
		prefix:    inForce.Prefix,
		hadCookie: rawCookie != "",
		host:      host,
		ipPrefix:  ipPrefix,
	}, true
}

// issueChallenge makes the page with a signed task. It returns false after an error: the
// request goes on then.
func (g *HumanCheckState) issueChallenge(r *http.Request, decision humanCheckDecision, siteLabel string, now time.Time) (interstitialPage, bool) {
	inForce := g.current.Load()
	returnTo := r.URL.RequestURI()
	token, payload, err := hc.IssueChallenge(inForce.ChallengeKey, decision.host, decision.ipPrefix, r.Header.Get("User-Agent"), returnTo, decision.policy.EffectiveDifficulty(), now)
	if err != nil {
		return interstitialPage{}, false
	}
	g.served.Add(1)
	return interstitialPage{
		SiteName:    siteLabel,
		Prefix:      inForce.Prefix,
		Token:       token,
		Salt:        payload.Salt,
		Challenge:   payload.Challenge,
		Max:         payload.Max,
		Return:      payload.Ret,
		UnderAttack: decision.result.Reason == hc.ReasonUnderAttack,
	}, true
}

// PutInForce does not write next to schild.db. What is missing in it, it makes anew.
func (g *HumanCheckState) PutInForce(next *PersistentHumanCheckState) {
	if next == nil {
		return
	}
	if !hc.ValidPrefix(next.Prefix) {
		next.Prefix = hc.NewPrefix()
	}
	if len(next.ChallengeKey) == 0 || len(next.ClearanceKey) == 0 {
		fresh := NewPersistentHumanCheckState(time.Now())
		if len(next.ChallengeKey) == 0 {
			next.ChallengeKey = fresh.ChallengeKey
		}
		if len(next.ClearanceKey) == 0 {
			next.ClearanceKey = fresh.ClearanceKey
		}
	}
	if next.Entries == nil {
		next.Entries = map[string]*humancheck.StoredHumanCheckPolicy{}
	}
	g.current.Store(next)
}

// Current returns the copy in force. Do not change it.
func (g *HumanCheckState) Current() *PersistentHumanCheckState { return g.current.Load() }

// Lookup returns the policy of website, nil without one.
func (g *HumanCheckState) Lookup(website string) *humancheck.StoredHumanCheckPolicy {
	if g == nil {
		return nil
	}
	return g.current.Load().Entries[website]
}

func (g *HumanCheckState) PolicyOf(website string) humancheck.StoredHumanCheckPolicy {
	stored := g.Lookup(website)
	if stored == nil {
		stored = &humancheck.StoredHumanCheckPolicy{Policy: hc.Policy{Website: website, Mode: hc.ModeOff}}
	}
	withDefaults := *stored
	policy := &withDefaults.Policy
	if policy.UnderAttack.Scope == "" {
		policy.UnderAttack.Scope = hc.UnderAttackOff
	}
	if policy.ClearanceTTLS == 0 {
		policy.ClearanceTTLS = hc.DefaultClearanceS
	}
	if policy.Difficulty == 0 {
		policy.Difficulty = hc.DefaultDifficulty
	}
	return withDefaults
}

func (g *HumanCheckState) Counts() humancheck.HumanCheckCounters {
	if g == nil {
		return humancheck.HumanCheckCounters{}
	}
	return humancheck.HumanCheckCounters{
		Served:  g.served.Load(),
		Passed:  g.passed.Load(),
		NoJS:    g.nojs.Load(),
		Invalid: g.invalid.Load(),
	}
}

func (g *HumanCheckState) markSaltSpent(salt string, exp int64, now time.Time) bool {
	g.spentSaltsLock.Lock()
	defer g.spentSaltsLock.Unlock()
	nowUnix := now.Unix()
	if spentUntil, ok := g.spentSalts[salt]; ok && spentUntil >= nowUnix {
		return false
	}
	if len(g.spentSalts) >= maxSpentSalts {
		for other, otherExp := range g.spentSalts {
			if otherExp < nowUnix {
				delete(g.spentSalts, other)
			}
		}
		if len(g.spentSalts) >= maxSpentSalts {
			// Bounded memory: evict arbitrary expired/oldest entries rather than grow unbounded.
			for other := range g.spentSalts {
				delete(g.spentSalts, other)
				if len(g.spentSalts) < maxSpentSalts/2 {
					break
				}
			}
		}
	}
	g.spentSalts[salt] = exp
	return true
}

func (g *HumanCheckState) allowAttempt(key string, now time.Time) bool {
	g.attemptsLock.Lock()
	defer g.attemptsLock.Unlock()
	windowStart := now.Add(-attemptsWindow)
	if len(g.attempts) >= maxPrefixesWithAttempts {
		for other, times := range g.attempts {
			if len(times) == 0 || times[len(times)-1].Before(windowStart) {
				delete(g.attempts, other)
			}
		}
	}
	before := g.attempts[key]
	inWindow := before[:0]
	for _, t := range before {
		if t.After(windowStart) {
			inWindow = append(inWindow, t)
		}
	}
	if len(inWindow) >= maxAttemptsPerWindow {
		g.attempts[key] = inWindow
		return false
	}
	g.attempts[key] = append(inWindow, now)
	return true
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*HumanCheckState) Destruct() error { return nil }

// stripClearanceCookie takes the cookie from r: the website has no use for it.
func stripClearanceCookie(r *http.Request) {
	raw := r.Header.Values("Cookie")
	if len(raw) == 0 {
		return
	}
	var kept []string
	for _, line := range raw {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			name, _, _ := strings.Cut(p, "=")
			if strings.TrimSpace(name) == hc.CookieName {
				continue
			}
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func parseVerifyBody(contentType string, body []byte) (token, number string, hasNum bool) {
	if strings.Contains(strings.ToLower(contentType), "application/json") {
		var fields struct {
			Token  string          `json:"token"`
			Number json.RawMessage `json:"number"`
		}
		if json.Unmarshal(body, &fields) == nil {
			s := strings.Trim(strings.TrimSpace(string(fields.Number)), `"`)
			return fields.Token, s, len(fields.Number) > 0 && s != "" && s != "null"
		}
		return "", "", false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return "", "", false
	}
	_, ok := values["number"]
	return values.Get("token"), values.Get("number"), ok && values.Get("number") != ""
}

func requestHost(r *http.Request, fallback string) string {
	host := strings.TrimSpace(r.Host)
	if colon := strings.LastIndexByte(host, ':'); colon > 0 && !strings.Contains(host[colon:], "]") {
		host = host[:colon]
	}
	if host == "" {
		return strings.ToLower(fallback)
	}
	return strings.ToLower(host)
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

var _ humancheck.HumanCheck = (*HumanCheckState)(nil)
