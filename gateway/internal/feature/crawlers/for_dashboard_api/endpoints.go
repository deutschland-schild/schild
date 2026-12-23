package for_dashboard_api

import (
	"errors"
	"log/slog"
	"net/http"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

type crawlerEndpoints struct {
	policies crawlers.CrawlerPolicies
	log      *slog.Logger
}

// Endpoints log the errors that are not the caller's.
func Endpoints(policies crawlers.CrawlerPolicies, log *slog.Logger) []dashboard.Endpoint {
	e := &crawlerEndpoints{policies: policies, log: log}
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/crawlers", Operation: "getCrawlerPolicy", Handler: e.getPolicy},
		{Method: "PUT", Path: "/websites/{website}/crawlers", Operation: "setCrawlerPolicy", Handler: e.setPolicy},
	}
}

func (e *crawlerEndpoints) getPolicy(w http.ResponseWriter, _ *http.Request, call dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, e.policyOf(call.Website.ID))
}

func (e *crawlerEndpoints) setPolicy(w http.ResponseWriter, r *http.Request, call dashboard.Call) {
	var input cc.Input
	if !dashboard.Decode(w, r, &input) {
		return
	}
	_, err := e.policies.SetPolicy(r.Context(), call.Website.ID, input.Next, crawlers.PolicyChange{Preset: input.Preset, Actor: cc.ActorDashboard, User: call.User})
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
		dashboard.Internal(w, e.log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, e.policyOf(call.Website.ID))
}

func (e *crawlerEndpoints) policyOf(website string) cc.WebsiteCrawlerPolicy {
	answer := cc.WebsiteCrawlerPolicy{Website: website, Policy: cc.Policy{}.Wire(), Presets: cc.PresetNames}
	if stored := e.policies.StoredPolicyOf(website); stored != nil {
		answer.Policy = stored.Policy.Wire()
		updatedAt, actor := stored.UpdatedAt.UTC().Format("2006-01-02T15:04:05.000Z"), stored.Actor
		answer.UpdatedAt, answer.Actor = &updatedAt, &actor
	}
	answer.CatalogueVersion, answer.Crawlers = e.policies.Catalogue()
	return answer
}
