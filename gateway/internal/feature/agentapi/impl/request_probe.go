package impl

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// probeDependencies are what the request test asks (FEAT-13).
type probeDependencies struct {
	// hosts of a website; false for an unknown id.
	hosts func(website string) ([]string, bool)
	// waf is the running instance, rule exceptions included; nil without the
	// module schild.waf.
	waf  func() waf.Instance
	mode func() string
	// effect is what a rule of a repository does now on a website, "" for
	// the gateway (contract/rules, FEAT-02, FEAT-04); nil: crs and local block, crowdsec
	// only detects.
	effect func(website string, repository rules.Repository, id int) rules.Rule
}

// probeBudget bounds the evaluation of one sample, probeSlots the samples at once.
const (
	probeBudget = 2 * time.Second
	probeSlots  = 2
)

var runningProbes = make(chan struct{}, probeSlots)

// sampleHeaders make a sample look like a browser request unless the agent
// sends its own: a missing User-Agent or Accept is a finding of its own.
var sampleHeaders = map[string]string{
	"User-Agent":      "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
	"Accept":          "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
	"Accept-Language": "de-DE,de;q=0.9",
}

func (s *AgentAPIService) probeDependencies() *probeDependencies {
	c := s.core
	return &probeDependencies{mode: func() string { return c.Settings.Mode() },
		waf: func() waf.Instance {
			if s.wafRules != nil {
				return s.wafRules.Instance()
			}
			return nil
		},
		hosts: func(id string) ([]string, bool) {
			w, ok := c.Websites().Website(id)
			return w.Hosts, ok
		},
		effect: func(website string, repository rules.Repository, id int) rules.Rule {
			return s.wafRules.Effect(website, repository, id, c.Settings.Mode(), time.Now())
		}}
}

func (s *AgentAPIService) testRequest(w http.ResponseWriter, r *http.Request) {
	var instance waf.Instance
	if s.probe != nil {
		instance = s.probe.waf()
	}
	if instance == nil {
		writeProblem(w, http.StatusNotFound, "not_found", "The request test is not available on this gateway.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, contractapi.MaxTestRequest+1))
	if err != nil || len(body) > contractapi.MaxTestRequest || r.Header.Get("Content-Type") != "application/json" {
		writeProblem(w, http.StatusBadRequest, "invalid", "Send application/json with a body of at most 64 KiB.")
		return
	}
	var req contractapi.TestRequest
	if json.Unmarshal(body, &req) != nil || !contractapi.ValidTestRequest(req) {
		writeProblem(w, http.StatusBadRequest, "invalid", "Name website, method and path (with query); content_type, at most 16 headers (no Host, Content-Length, Transfer-Encoding) and a body of at most 64 KiB are optional.")
		return
	}
	// The contract's path pattern lets a broken escape through ("/%zz"), on
	// which httptest.NewRequest below would panic. A server would refuse such
	// a request line with 400 before any rule runs.
	if _, err := url.ParseRequestURI(req.Path); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid", "The path is no valid request target (check its percent escapes).")
		return
	}
	hosts, ok := s.probe.hosts(req.Website)
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "No website with this id, see schild_websites.")
		return
	}
	if len(hosts) == 0 {
		writeProblem(w, http.StatusConflict, contractapi.CodeWebsiteNoHosts, "This website has no hosts; its requests cannot be told apart from those of other websites.")
		return
	}
	select {
	case runningProbes <- struct{}{}:
		defer func() { <-runningProbes }()
	default:
		w.Header().Set("Retry-After", "1")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Another sample is being tested. Try again in a second.")
		return
	}
	sample := httptest.NewRequestWithContext(r.Context(), req.Method, req.Path, strings.NewReader(req.Body))
	sample.Host = sampleHost(hosts[0])
	for k, v := range sampleHeaders {
		sample.Header.Set(k, v)
	}
	for k, v := range req.Headers {
		sample.Header.Set(k, v)
	}
	if req.ContentType != "" {
		sample.Header.Set("Content-Type", req.ContentType)
	}
	if req.Body == "" {
		sample.Body, sample.ContentLength = http.NoBody, 0
	}
	analysis, hits, err := instance.Probe(sample, probeBudget)
	if err != nil {
		if le, ok := hard_limits.IsLimit(err); ok {
			writeProblem(w, http.StatusUnprocessableEntity, "sample_refused", "A real request like this gets "+strconv.Itoa(le.Status)+" "+le.Code+" before any rule runs.")
			return
		}
		writeProblem(w, http.StatusServiceUnavailable, "sample_timeout", "The sample took longer than 2 s to evaluate.")
		return
	}
	// The test answers for the website it names: a repository has the
	// state that website sets (FEAT-02, FEAT-04).
	var effect func(rules.Repository, int) rules.Rule
	if s.probe.effect != nil {
		effect = func(repository rules.Repository, id int) rules.Rule {
			return s.probe.effect(req.Website, repository, id)
		}
	}
	writeJSON(w, testResult(req, s.probe.mode(), analysis, hits, effect))
}

// sampleHost is a Host header of a website host: www for a wildcard label.
func sampleHost(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	labels := strings.Split(h, ".")
	for i, l := range labels {
		if l == "*" {
			labels[i] = "www"
		}
	}
	return strings.Join(labels, ".")
}

// testRun carries the match and suggestion state of one request test.
type testRun struct {
	res      *contractapi.TestResult
	where    map[int][]waf.ProbeHit
	byTarget map[testTargetKey][]int
	order    []testTargetKey
}

// testTargetKey names a suggestion group: one field and repository.
type testTargetKey struct{ repo, target string }

// testResult names where each rule hit and groups the hits of crs and
// crowdsec rules on named fields into exception suggestions, one per field
// and repository.
func testResult(req contractapi.TestRequest, mode string, a *waf.Analysis, hits []waf.ProbeHit, effect func(rules.Repository, int) rules.Rule) contractapi.TestResult {
	// A repository off on this website reads as if its rules were not loaded
	// (FEAT-02, FEAT-04, contracts/website-scope.md section 4), as in gate.applyRules.
	a.Without(offOnWebsite(effect, rules.RepoCRS, 0), offOnWebsite(effect, rules.RepoLocal, 0))
	res := contractapi.TestResult{Website: req.Website, Anomaly: a.CRSAnomaly, AnomalyThreshold: a.Threshold,
		WouldBlock: a.CRSBlock && blocksOnWebsite(effect, rules.RepoCRS, 0) || a.LocalBlock && blocksOnWebsite(effect, rules.RepoLocal, 0),
		Matches:    []contractapi.TestMatch{}, Suggestions: []contractapi.ExceptionSuggestion{}}
	tr := &testRun{res: &res, where: probeHitsByID(hits), byTarget: map[testTargetKey][]int{}}
	for _, m := range a.Matches {
		if !testMatchCounts(m) {
			continue // exceptions in force are no finding
		}
		repo, id := matchRepository(m)
		if offOnWebsite(effect, repo, id) {
			continue
		}
		if repo == rules.RepoCrowdsec && blocksOnWebsite(effect, repo, id) {
			res.WouldBlock = true
		}
		tr.addRule(req, m, repo, id)
	}
	tr.suggestions(req)
	return res
}

// testMatchCounts reports whether a match is a finding: internal matches and
// exceptions in force are none.
func testMatchCounts(m waf.Match) bool {
	return m.Source != waf.SourceInternal && !m.Exception && (m.ID < contractapi.ExceptionIDMin || m.ID > contractapi.ExceptionIDMax)
}

// addRule adds the matches of one rule and its named-field hits.
func (tr *testRun) addRule(req contractapi.TestRequest, m waf.Match, repo rules.Repository, id int) {
	rule := strconv.Itoa(id)
	suggest := repo == rules.RepoCrowdsec || repo == rules.RepoCRS && m.Points > 0
	path := contractapi.SuggestPath(req.Path)
	seen := map[string]bool{}
	for _, h := range tr.where[m.ID] {
		target := h.Variable
		if h.Key != "" {
			target += ":" + h.Key
		}
		if seen[target] || len(target) > 200 {
			continue
		}
		seen[target] = true
		tr.res.Matches = append(tr.res.Matches, contractapi.TestMatch{Repository: repo.String(), Rule: rule, Msg: m.Msg, Severity: m.Severity, Points: m.Points, Target: target})
		t := contractapi.SuggestTarget(h.Variable, h.Key)
		if t == "" || path == "" || !suggest || !contractapi.IsExceptionRule(repo.String(), id) {
			continue
		}
		tr.addTarget(testTargetKey{repo.String(), t}, id)
	}
	if len(seen) == 0 {
		tr.res.Matches = append(tr.res.Matches, contractapi.TestMatch{Repository: repo.String(), Rule: rule, Msg: m.Msg, Severity: m.Severity, Points: m.Points})
	}
}

// addTarget adds a rule id to a suggestion group, keeping the order the
// groups were first seen.
func (tr *testRun) addTarget(k testTargetKey, id int) {
	if _, ok := tr.byTarget[k]; !ok {
		tr.order = append(tr.order, k)
	}
	if !slices.Contains(tr.byTarget[k], id) {
		tr.byTarget[k] = append(tr.byTarget[k], id)
	}
}

// suggestions writes the suggestion of each group when its path is valid.
func (tr *testRun) suggestions(req contractapi.TestRequest) {
	path := contractapi.SuggestPath(req.Path)
	if path == "" {
		return
	}
	for _, k := range tr.order {
		ids := slices.Clone(tr.byTarget[k])
		slices.Sort(ids)
		if len(ids) > contractapi.MaxExceptionRules {
			ids = ids[:contractapi.MaxExceptionRules]
		}
		list := make([]string, len(ids))
		for i, id := range ids {
			list[i] = strconv.Itoa(id)
		}
		tr.res.Suggestions = append(tr.res.Suggestions, contractapi.ExceptionSuggestion{Website: req.Website, Path: path, Target: k.target, Repository: k.repo, Rules: list})
	}
}

// probeHitsByID groups probe hits by rule id.
func probeHitsByID(hits []waf.ProbeHit) map[int][]waf.ProbeHit {
	where := map[int][]waf.ProbeHit{}
	for _, h := range hits {
		where[h.ID] = append(where[h.ID], h)
	}
	return where
}

// matchRepository names the repository of a match and the rule id it has
// there: the base id for crowdsec, the SecRule id for the others.
func matchRepository(m waf.Match) (rules.Repository, int) {
	switch m.Source {
	case waf.SourceCrowdsec:
		return rules.RepoCrowdsec, m.Hub.BaseID
	case waf.SourceLocal:
		return rules.RepoLocal, m.ID
	}
	return rules.RepoCRS, m.ID
}

// blocksOnWebsite reports whether a rule would block with its repository's state and
// status (or would block, in observe).
func blocksOnWebsite(effect func(rules.Repository, int) rules.Rule, repository rules.Repository, id int) bool {
	if effect == nil {
		return repository != rules.RepoCrowdsec
	}
	e := effect(repository, id).Effect
	return e == rules.EffectBlock || e == rules.EffectWouldBlock
}

// offOnWebsite reports whether a rule's repository is off on the tested website (FEAT-02, FEAT-04).
func offOnWebsite(effect func(rules.Repository, int) rules.Rule, repository rules.Repository, id int) bool {
	return effect != nil && effect(repository, id).Effect == rules.EffectOff
}
