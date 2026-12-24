package for_agent_api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"time"
	"unicode/utf8"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

type crawlerEndpoints struct {
	policies crawlers.CrawlerPolicies
	websites func() *modules.WebsitesOfConfig
}

func Endpoints(policies crawlers.CrawlerPolicies, websites func() *modules.WebsitesOfConfig) []agentapi.Endpoint {
	e := &crawlerEndpoints{policies: policies, websites: websites}
	return []agentapi.Endpoint{
		{Method: "GET", Path: "/crawlers", Operation: "getAgentCrawlers", Handler: e.getPolicies},
		{Method: "POST", Path: "/crawlers", Operation: contractapi.OpSetCrawlers, Handler: e.setPolicy, Writes: true,
			Scope:   contractapi.ScopeCrawlersWrite,
			NoScope: "This token may not change the crawler policy. Create one on the host: schild token add --scope crawlers:write --expires 90d --label NAME"},
	}
}

// policyOf is one website of getAgentCrawlers.
func (e *crawlerEndpoints) policyOf(website string) cc.AgentPolicy {
	out := cc.AgentPolicy{Website: website, Policy: cc.Policy{}.Wire(), Crawlers: e.policies.CountsOf(website)}
	if stored := e.policies.StoredPolicyOf(website); stored != nil {
		out.Policy = stored.Policy.Wire()
		updatedAt, actor := formatTime(stored.UpdatedAt), stored.Actor
		out.UpdatedAt, out.Actor = &updatedAt, &actor
	}
	return out
}

// getPolicies is getAgentCrawlers: every website of this gateway, or one.
func (e *crawlerEndpoints) getPolicies(w http.ResponseWriter, r *http.Request) {
	out := cc.AgentList{Since: formatTime(e.policies.CountingSince()), Items: []cc.AgentPolicy{}}
	var websites []string
	if site := r.URL.Query().Get("site"); site != "" {
		if _, ok := e.websites().Website(site); !ok {
			problem.Write(w, http.StatusNotFound, "not_found", "No website with this id; see listWebsites.")
			return
		}
		websites = []string{site}
	} else {
		for _, x := range e.websites().Websites {
			websites = append(websites, x.ID)
		}
		sort.Strings(websites)
	}
	for _, website := range websites {
		out.Items = append(out.Items, e.policyOf(website))
	}
	writeAgentJSON(w, out)
}

// setPolicy is setAgentCrawlers.
func (e *crawlerEndpoints) setPolicy(w http.ResponseWriter, r *http.Request) {
	var req cc.SetRequest
	if !readAgentBody(w, r, &req) {
		return
	}
	if req.Website == "" || req.Reason == "" || !validReason(req.Reason) {
		problem.Write(w, http.StatusBadRequest, "invalid", "Name website, exactly one of category, bot, impersonators or preset, and a reason (at most 300 characters, no control characters).")
		return
	}
	req.Reason = contractapi.Sanitize(req.Reason, contractapi.MaxReason)
	// The agent API put the token that calls into the origin of the change.
	origin, _ := auditlog.OriginOf(r.Context())
	_, err := e.policies.SetPolicy(r.Context(), req.Website, func(cur cc.Policy) (cc.Policy, error) { return req.Apply(cur, e.policies.IsKnownBot) },
		crawlers.PolicyChange{Preset: req.Preset, Actor: cc.ActorAgent, TokenID: origin.Actor.ID, TokenLabel: origin.Actor.Label, Reason: req.Reason})
	var fieldError *cc.FieldError
	switch {
	case errors.Is(err, crawlers.ErrUnknownWebsite):
		problem.Write(w, http.StatusNotFound, "not_found", "No website with this id; see listWebsites.")
		return
	case errors.As(err, &fieldError) && fieldError.Field == "website":
		problem.Write(w, http.StatusConflict, "conflict", "Not every request of this website runs through schild; a crawler rule would not hold everywhere.")
		return
	case errors.As(err, &fieldError):
		problem.Write(w, http.StatusBadRequest, "invalid", fieldError.Error())
		return
	case err != nil:
		problem.Write(w, http.StatusInternalServerError, "internal", "The crawler policy could not be stored. Nothing changed.")
		return
	}
	writeAgentJSON(w, e.policyOf(req.Website))
}

func writeAgentJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// maxAgentBody bounds the body of setAgentCrawlers.
const maxAgentBody = 2 << 10

// readAgentBody reads the JSON body of setAgentCrawlers; unknown fields
// are refused (nothing is charged, nothing else is set).
func readAgentBody(w http.ResponseWriter, r *http.Request, req *cc.SetRequest) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		problem.Write(w, http.StatusBadRequest, "invalid", "Content-Type must be application/json.")
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAgentBody+1))
	if err != nil || len(body) > maxAgentBody {
		problem.Write(w, http.StatusBadRequest, "invalid", "The body is limited to 2 KiB.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(req) != nil {
		problem.Write(w, http.StatusBadRequest, "invalid", "The body is not valid JSON of setAgentCrawlers.")
		return false
	}
	return true
}

// validReason: the text is free, its shape is not (OpenAPI pattern).
func validReason(s string) bool {
	if utf8.RuneCountInString(s) > contractapi.MaxReason {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
