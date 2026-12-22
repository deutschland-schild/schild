package crawlers

import (
	"errors"
	"net/http"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

var _ dashboard.HasRoutes = (*Service)(nil)

// DashboardRoutes are the operations of crawler control in the dashboard API.
func (s *Service) DashboardRoutes() []dashboard.Route {
	return []dashboard.Route{
		{Method: "GET", Path: "/websites/{website}/crawlers", Operation: "getCrawlerPolicy", Handler: s.dashboardGet},
		{Method: "PUT", Path: "/websites/{website}/crawlers", Operation: "setCrawlerPolicy", Handler: s.dashboardSet},
	}
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// noCatalogue is the catalogue version in a build without the module schild.bots,
// as the overview of the bots has it.
const noCatalogue = "2000-01-01.0"

// dashboardState is getCrawlerPolicy and setCrawlerPolicy.
func (s *Service) dashboardState(website string) cc.WebsiteCrawlerPolicy {
	st := cc.WebsiteCrawlerPolicy{Website: website, Policy: cc.Policy{}.Wire(), CatalogueVersion: noCatalogue, Crawlers: []cc.CatalogueEntry{}, Presets: cc.PresetNames}
	if x := s.Entry(website); x != nil {
		st.Policy = x.Policy.Wire()
		u, actor := ts(x.UpdatedAt), x.Actor
		st.UpdatedAt, st.Actor = &u, &actor
	}
	known := s.Bots()
	if known == nil {
		return st
	}
	st.CatalogueVersion = known.CatalogueVersion()
	for id := 1; id <= known.NumBots(); id++ {
		b := known.Bot(uint16(id))
		st.Crawlers = append(st.Crawlers, cc.CatalogueEntry{ID: b.ID, Name: b.Name, Operator: b.Operator, Category: b.Category, Verifiable: b.Verify.Ranges != ""})
	}
	return st
}

func (s *Service) dashboardGet(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardState(c.Website.ID))
}

func (s *Service) dashboardSet(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in cc.Input
	if !dashboard.Decode(w, r, &in) {
		return
	}
	_, err := s.SetPolicy(r.Context(), c.Website.ID, in.Next, Change{Preset: in.Preset, Actor: cc.ActorDashboard, User: c.User})
	var fe *cc.FieldError
	switch {
	case errors.As(err, &fe) && fe.Field == "website":
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", "Nicht jede Anfrage dieser Website läuft durch Schild. Eine Crawler-Regel würde nicht überall greifen.", nil)
		return
	case errors.As(err, &fe):
		ptr := "/" + fe.Field
		if fe.Key != "" {
			ptr += "/" + fe.Key
		}
		dashboard.Invalid(w, fe.Error(), dashboard.FieldError{Pointer: ptr, Detail: fe.Msg})
		return
	case err != nil:
		dashboard.Internal(w, s.core.Log, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, s.dashboardState(c.Website.ID))
}
