package impl

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl/interstitial_page"
)

// humanCheckDecision is what follows from the policy for one request.
type humanCheckDecision struct {
	result    hc.Result
	policy    hc.Policy
	hadCookie bool
	host      string
	ipPrefix  string
}

const (
	sourceKind         = "human_check"
	minNoJSContinueAge = 2 * time.Second
)

// AnswerEndpoint takes the solution of the task: POST {prefix}verify, and {prefix}continue
// without JavaScript.
func (s *HumanCheckService) AnswerEndpoint(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	action, ok := s.endpointAction(r.URL.Path)
	if !ok {
		return hot_path.StageResult{}
	}
	// With facts in the closure, every request would allocate them.
	website, client, start := facts.Website, facts.Client, facts.Start
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{decisions.NewSource(sourceKind, action)}, Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
		return s.writeEndpoint(w, r, website, client, action, start)
	}}
}

// Answer evaluates the website's browser verification / Under Attack policy
// (ADR-0017 v1_cut) and answers with the "Kurze Prüfung" interstitial when needed. A
// request that passes loses the clearance cookie. Any internal error fails open
// so visitors are never locked out.
func (s *HumanCheckService) Answer(r *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) hot_path.StageResult {
	decision, active := s.decide(r, facts, overObservedLimit)
	if !active {
		return hot_path.StageResult{}
	}
	if decision.result.Answer == hc.AnswerPass {
		if decision.hadCookie {
			stripClearanceCookie(r)
		}
		return hot_path.StageResult{}
	}
	page, ok := s.issueChallenge(r, decision, facts.Website, facts.Start)
	if !ok {
		return hot_path.StageResult{}
	}
	status := decision.result.Status
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: []decisions.Source{decisions.NewSource(sourceKind, decision.result.Reason)}, Write: func(w http.ResponseWriter, r *http.Request) int {
		interstitial_page.WriteInterstitialPage(w, r, page)
		return status
	}}
}

// endpointAction is "verify" or "continue". ok is false for any other path.
func (s *HumanCheckService) endpointAction(path string) (action string, ok bool) {
	_, keys := s.inForce("")
	for _, prefix := range []string{keys.Prefix, keys.PrevPrefix} {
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

// writeEndpoint returns the status it wrote.
func (s *HumanCheckService) writeEndpoint(w http.ResponseWriter, r *http.Request, website string, clientIP netip.Addr, action string, now time.Time) int {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return http.StatusMethodNotAllowed
	}
	ipPrefix := hc.IPPrefix(clientIP)
	if !s.solutions.allowAttempt(ipPrefix, now) {
		s.count(countInvalid)
		w.WriteHeader(http.StatusTooManyRequests)
		return http.StatusTooManyRequests
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, hc.MaxEndpointBodyLen+1))
	if err != nil || len(body) > hc.MaxEndpointBodyLen {
		s.count(countInvalid)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}

	token, numStr, hasNum := parseVerifyBody(r.Header.Get("Content-Type"), body)
	if token == "" {
		s.count(countInvalid)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	checkPoW := action == "verify"
	number := 0
	if checkPoW {
		if !hasNum {
			s.count(countInvalid)
			w.WriteHeader(http.StatusBadRequest)
			return http.StatusBadRequest
		}
		n, err := strconv.Atoi(strings.TrimSpace(numStr))
		if err != nil {
			s.count(countInvalid)
			w.WriteHeader(http.StatusBadRequest)
			return http.StatusBadRequest
		}
		number = n
	}

	stored, keys := s.inForce(website)
	host := requestHost(r, website)
	userAgent := r.Header.Get("User-Agent")
	payload, err := hc.VerifyChallenge(validKeys(keys.ChallengeKey, keys.PrevChallengeKey), token, host, ipPrefix, userAgent, number, checkPoW, now)
	if err != nil {
		s.count(countInvalid)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	if !s.solutions.markSaltSpent(payload.Salt, payload.Exp, now) {
		s.count(countInvalid)
		w.WriteHeader(http.StatusBadRequest)
		return http.StatusBadRequest
	}
	if !checkPoW {
		// Under Attack requires the PoW check; reject direct continue submits.
		if stored != nil && stored.Policy.UnderAttack.Active(now) {
			if stored.Policy.UnderAttack.Scope == hc.UnderAttackAll ||
				(stored.Policy.UnderAttack.Scope == hc.UnderAttackAdmin && hc.IsAdminPath(payload.Ret)) {
				s.count(countInvalid)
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
			s.count(countInvalid)
			http.Redirect(w, r, payload.Ret, http.StatusSeeOther)
			return http.StatusSeeOther
		}
	}

	kind := hc.ClearanceNoJS
	if checkPoW {
		kind = hc.ClearancePoW
		s.count(countPassed)
	} else {
		s.count(countNoJS)
	}
	ttl := time.Duration(hc.DefaultClearanceS) * time.Second
	if stored != nil {
		ttl = stored.Policy.EffectiveTTL()
	}
	clearance := hc.ClearanceValue(keys.ClearanceKey, host, kind, ipPrefix, userAgent, now.Add(ttl))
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

// decide returns false when the policy of the website asks for no check.
func (s *HumanCheckService) decide(r *http.Request, facts hot_path.RequestFacts, overObservedLimit bool) (humanCheckDecision, bool) {
	website, now := facts.Website, facts.Start
	stored, keys := s.inForce(website)
	if stored == nil || stored.Policy.Mode == hc.ModeOff && !stored.Policy.UnderAttack.Active(now) {
		return humanCheckDecision{}, false
	}

	host := requestHost(r, website)
	ipPrefix := hc.IPPrefix(facts.Client)
	userAgent := r.Header.Get("User-Agent")
	rawCookie := ""
	if c, err := r.Cookie(hc.CookieName); err == nil {
		rawCookie = c.Value
	}
	clearance := hc.VerifyClearance(validKeys(keys.ClearanceKey, keys.PrevClearanceKey), rawCookie, host, ipPrefix, userAgent, now)
	result := hc.Decide(hc.Input{
		Policy:            stored.Policy,
		Method:            r.Method,
		Path:              r.URL.Path,
		Accept:            r.Header.Get("Accept"),
		SecFetchMode:      r.Header.Get("Sec-Fetch-Mode"),
		Allowlisted:       facts.FromOwnAddress(),
		GoodBot:           isGoodBotCategory(s.verifiedBotCategory(userAgent, facts.Client)),
		Clearance:         clearance,
		SharedScenarioHit: overObservedLimit && isSharedNetwork(facts.Geo.NetClass),
		Now:               now,
	})
	return humanCheckDecision{
		result:    result,
		policy:    stored.Policy,
		hadCookie: rawCookie != "",
		host:      host,
		ipPrefix:  ipPrefix,
	}, true
}

// issueChallenge makes the page with a signed task. It returns false after an error: the
// request goes on then.
func (s *HumanCheckService) issueChallenge(r *http.Request, decision humanCheckDecision, siteLabel string, now time.Time) (interstitial_page.InterstitialPage, bool) {
	_, keys := s.inForce(siteLabel)
	returnTo := r.URL.RequestURI()
	token, payload, err := hc.IssueChallenge(keys.ChallengeKey, decision.host, decision.ipPrefix, r.Header.Get("User-Agent"), returnTo, decision.policy.EffectiveDifficulty(), now)
	if err != nil {
		return interstitial_page.InterstitialPage{}, false
	}
	s.count(countServed)
	return interstitial_page.InterstitialPage{
		SiteName:    siteLabel,
		Prefix:      keys.Prefix,
		Token:       token,
		Salt:        payload.Salt,
		Challenge:   payload.Challenge,
		Max:         payload.Max,
		Return:      payload.Ret,
		UnderAttack: decision.result.Reason == hc.ReasonUnderAttack,
	}, true
}

// verifiedBotCategory is the category of the bot that a client names, such as
// "search_engine". It is "" for a client that names none, or whose address is not that of the
// bot, and for everyone in a build without schild.bots.
func (s *HumanCheckService) verifiedBotCategory(userAgent string, client netip.Addr) string {
	client = client.Unmap()
	if s.bots == nil || userAgent == "" || !client.IsValid() {
		return ""
	}
	id, category := s.bots.MatchUA(userAgent)
	if id == 0 || s.bots.Verify(id, client) != bots.BotVerified || category < 0 || category >= len(monitoring.BotCategories) {
		return ""
	}
	return monitoring.BotCategories[category]
}

// isGoodBotCategory reports whether a verified bot of the category needs no check
// (contracts/human-check.md §2.3).
func isGoodBotCategory(category string) bool {
	switch category {
	case "search_engine", "monitoring", "preview_social", "feed_reader":
		return true
	}
	return false
}

// isSharedNetwork reports whether many visitors share an address of the network.
func isSharedNetwork(netClass string) bool {
	return netClass == "cgnat" || netClass == "mobile" || netClass == "tor"
}

func validKeys(current, before []byte) [][]byte {
	if len(before) > 0 {
		return [][]byte{current, before}
	}
	return [][]byte{current}
}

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
