package impl

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"unicode/utf8"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/lib/problem"
)

// AgentEndpoints are the operations of crawler control in the agent API.
func (s *CrawlersService) AgentEndpoints() []agentapi.Endpoint {
	return []agentapi.Endpoint{
		{Method: "GET", Path: "/crawlers", Operation: "getAgentCrawlers", Handler: s.agentGetPolicies},
		{Method: "POST", Path: "/crawlers", Operation: contractapi.OpSetCrawlers, Handler: s.agentSetPolicy, Writes: true,
			Scope:   contractapi.ScopeCrawlersWrite,
			NoScope: "This token may not change the crawler policy. Create one on the host: schild token add --scope crawlers:write --expires 90d --label NAME"},
	}
}

// agentPolicy is one website of getAgentCrawlers.
func (s *CrawlersService) agentPolicy(website string) cc.AgentPolicy {
	out := cc.AgentPolicy{Website: website, Policy: cc.Policy{}.Wire(), Crawlers: []cc.BotCount{}}
	var policy cc.Policy
	if stored := s.StoredPolicyOf(website); stored != nil {
		policy = stored.Policy
		out.Policy = policy.Wire()
		updatedAt, actor := formatTime(stored.UpdatedAt), stored.Actor
		out.UpdatedAt, out.Actor = &updatedAt, &actor
	}
	botCatalogue := s.BotCatalogue()
	if botCatalogue == nil {
		return out
	}
	counts := map[uint16]BotOutcomeCounts{}
	for _, count := range s.OutcomesOf(website) {
		counts[count.Bot] = count
	}
	named := map[uint16]bool{}
	for id := range policy.Bots {
		if number, ok := botCatalogue.BotID(id); ok {
			named[number] = true
		}
	}
	for id := 1; id <= botCatalogue.NumBots(); id++ {
		bot := botCatalogue.Bot(uint16(id))
		count, counted := counts[uint16(id)]
		rule := cc.RuleFor(policy, bot.ID, bot.Category, "")
		if !counted && !named[uint16(id)] {
			continue
		}
		action := cc.Allow
		if rule != cc.RuleNone {
			action = cc.Block
		}
		out.Crawlers = append(out.Crawlers, cc.BotCount{Bot: bot.ID, Name: bot.Name, Category: bot.Category, Rule: action, Blocked: int64(count.Blocked), WouldBlock: int64(count.WouldBlock)})
	}
	sort.SliceStable(out.Crawlers, func(i, j int) bool {
		stored, y := out.Crawlers[i], out.Crawlers[j]
		if stored.Blocked+stored.WouldBlock != y.Blocked+y.WouldBlock {
			return stored.Blocked+stored.WouldBlock > y.Blocked+y.WouldBlock
		}
		return stored.Bot < y.Bot
	})
	return out
}

// agentGetPolicies is getAgentCrawlers: every website of this gateway, or one.
func (s *CrawlersService) agentGetPolicies(w http.ResponseWriter, r *http.Request) {
	out := cc.AgentList{Since: formatTime(s.CountingSince()), Items: []cc.AgentPolicy{}}
	var websites []string
	if site := r.URL.Query().Get("site"); site != "" {
		if _, ok := s.core.Sites.View().Website(site); !ok {
			problem.Write(w, http.StatusNotFound, "not_found", "No website with this id; see listWebsites.")
			return
		}
		websites = []string{site}
	} else {
		for _, x := range s.core.Sites.View().Websites() {
			websites = append(websites, x.ID)
		}
		sort.Strings(websites)
	}
	for _, website := range websites {
		out.Items = append(out.Items, s.agentPolicy(website))
	}
	writeAgentJSON(w, out)
}

// agentSetPolicy is setAgentCrawlers.
func (s *CrawlersService) agentSetPolicy(w http.ResponseWriter, r *http.Request) {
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
	_, err := s.SetPolicy(r.Context(), req.Website, func(cur cc.Policy) (cc.Policy, error) { return req.Apply(cur, s.isKnownBot) },
		PolicyChange{Preset: req.Preset, Actor: cc.ActorAgent, TokenID: origin.Actor.ID, TokenLabel: origin.Actor.Label, Reason: req.Reason})
	var fieldError *cc.FieldError
	switch {
	case errors.Is(err, errUnknownWebsite):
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
	writeAgentJSON(w, s.agentPolicy(req.Website))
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

var _ agentapi.ProvidesAgentEndpoints = (*CrawlersService)(nil)
