package impl

import (
	"errors"
	"net/http"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// DashboardEndpoints are the operations of crawler control in the dashboard API.
func (s *CrawlersService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/crawlers", Operation: "getCrawlerPolicy", Handler: s.dashboardGetPolicy},
		{Method: "PUT", Path: "/websites/{website}/crawlers", Operation: "setCrawlerPolicy", Handler: s.dashboardSetPolicy},
	}
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// noCatalogue is the catalogue version in a build without the module schild.bots,
// as the overview of the bots has it.
const noCatalogue = "2000-01-01.0"

// dashboardPolicy is the answer of getCrawlerPolicy and setCrawlerPolicy.
func (s *CrawlersService) dashboardPolicy(website string) cc.WebsiteCrawlerPolicy {
	answer := cc.WebsiteCrawlerPolicy{Website: website, Policy: cc.Policy{}.Wire(), CatalogueVersion: noCatalogue, Crawlers: []cc.CatalogueEntry{}, Presets: cc.PresetNames}
	if stored := s.StoredPolicyOf(website); stored != nil {
		answer.Policy = stored.Policy.Wire()
		updatedAt, actor := formatTime(stored.UpdatedAt), stored.Actor
		answer.UpdatedAt, answer.Actor = &updatedAt, &actor
	}
	botCatalogue := s.BotCatalogue()
	if botCatalogue == nil {
		return answer
	}
	answer.CatalogueVersion = botCatalogue.CatalogueVersion()
	for id := 1; id <= botCatalogue.NumBots(); id++ {
		bot := botCatalogue.Bot(uint16(id))
		answer.Crawlers = append(answer.Crawlers, cc.CatalogueEntry{ID: bot.ID, Name: bot.Name, Operator: bot.Operator, Category: bot.Category, Verifiable: bot.Verify.Ranges != ""})
	}
	return answer
}

func (s *CrawlersService) dashboardGetPolicy(w http.ResponseWriter, _ *http.Request, call dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardPolicy(call.Website.ID))
}

func (s *CrawlersService) dashboardSetPolicy(w http.ResponseWriter, r *http.Request, call dashboard.Call) {
	var input cc.Input
	if !dashboard.Decode(w, r, &input) {
		return
	}
	_, err := s.SetPolicy(r.Context(), call.Website.ID, input.Next, PolicyChange{Preset: input.Preset, Actor: cc.ActorDashboard, User: call.User})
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
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardPolicy(call.Website.ID))
}

var _ dashboard.ProvidesDashboardEndpoints = (*CrawlersService)(nil)
