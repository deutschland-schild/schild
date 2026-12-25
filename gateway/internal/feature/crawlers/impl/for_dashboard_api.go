package impl

import (
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/author"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

func (s *CrawlersService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/crawlers", Operation: "getCrawlerPolicy", Handler: s.getCrawlerPolicy},
		{Method: "PUT", Path: "/websites/{website}/crawlers", Operation: "setCrawlerPolicy", Handler: s.setCrawlerPolicy},
	}
}

func (s *CrawlersService) getCrawlerPolicy(w http.ResponseWriter, _ *http.Request, call dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardPolicyOf(call.Website.ID))
}

func (s *CrawlersService) setCrawlerPolicy(w http.ResponseWriter, r *http.Request, call dashboard.Call) {
	var input cc.Input
	if !dashboard.Decode(w, r, &input) {
		return
	}
	_, err := s.SetPolicy(r.Context(), call.Website.ID, input.Next, crawlers.PolicyChange{Preset: input.Preset, Actor: author.Dashboard, User: call.User})
	var fieldError *cc.FieldError
	switch {
	case errors.As(err, &fieldError) && fieldError.Field == "website":
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Nicht jede Anfrage dieser Website läuft durch Schild. Eine Crawler-Regel würde nicht überall greifen.", nil)
		return
	case errors.As(err, &fieldError):
		pointer := "/" + fieldError.Field
		if fieldError.Key != "" {
			pointer += "/" + fieldError.Key
		}
		dashboard.Invalid(w, fieldError.Error(), dashboard.FieldError{Pointer: pointer, Detail: fieldError.Msg})
		return
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardPolicyOf(call.Website.ID))
}

func (s *CrawlersService) dashboardPolicyOf(website string) cc.WebsiteCrawlerPolicy {
	answer := cc.WebsiteCrawlerPolicy{Website: website, Policy: cc.Policy{}.Wire(), Presets: cc.PresetNames}
	if stored := s.StoredPolicyOf(website); stored != nil {
		answer.Policy = stored.Policy.Wire()
		updatedAt, actor := formatTime(stored.UpdatedAt), stored.Actor
		answer.UpdatedAt, answer.Actor = &updatedAt, &actor
	}
	answer.CatalogueVersion, answer.Crawlers = s.Catalogue()
	return answer
}
