package impl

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
	"github.com/deutschland-schild/schild/contract/author"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

func (s *CrawlersService) AgentEndpoints() []agentapi.Endpoint {
	return []agentapi.Endpoint{
		{Method: "GET", Path: "/crawlers", Operation: "getAgentCrawlers", Handler: s.getAgentCrawlers},
		{Method: "POST", Path: "/crawlers", Operation: contractapi.OpSetCrawlers, Handler: s.setAgentCrawlers, Writes: true,
			Scope:   contractapi.ScopeCrawlersWrite,
			NoScope: "This token may not change the crawler policy. Create one on the host: schild token add --scope crawlers:write --expires 90d --label NAME"},
	}
}

// agentPolicyOf is one website of getAgentCrawlers.
func (s *CrawlersService) agentPolicyOf(website string) cc.AgentPolicy {
	out := cc.AgentPolicy{Website: website, Policy: cc.Policy{}.Wire(), Crawlers: s.CountsOf(website)}
	if stored := s.StoredPolicyOf(website); stored != nil {
		out.Policy = stored.Policy.Wire()
		updatedAt, actor := formatTime(stored.UpdatedAt), stored.Actor
		out.UpdatedAt, out.Actor = &updatedAt, &actor
	}
	return out
}

// getAgentCrawlers lists every website of this gateway, or one.
func (s *CrawlersService) getAgentCrawlers(w http.ResponseWriter, r *http.Request) {
	out := cc.AgentList{Since: formatTime(s.CountingSince()), Items: []cc.AgentPolicy{}}
	var websites []string
	if site := r.URL.Query().Get("site"); site != "" {
		if _, ok := s.core.Websites().Website(site); !ok {
			problem.Write(w, http.StatusNotFound, "not_found", "No website with this id; see listWebsites.")
			return
		}
		websites = []string{site}
	} else {
		for _, x := range s.core.Websites().Websites {
			websites = append(websites, x.ID)
		}
		sort.Strings(websites)
	}
	for _, website := range websites {
		out.Items = append(out.Items, s.agentPolicyOf(website))
	}
	writeAgentJSON(w, out)
}

func (s *CrawlersService) setAgentCrawlers(w http.ResponseWriter, r *http.Request) {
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
	origin, _ := audit_log.OriginOf(r.Context())
	_, err := s.SetPolicy(r.Context(), req.Website, func(cur cc.Policy) (cc.Policy, error) { return req.Apply(cur, s.IsKnownBot) },
		crawlers.PolicyChange{Preset: req.Preset, Actor: author.Agent, TokenID: origin.Actor.ID, TokenLabel: origin.Actor.Label, Reason: req.Reason})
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
	writeAgentJSON(w, s.agentPolicyOf(req.Website))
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
