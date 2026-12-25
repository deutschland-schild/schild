package impl

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// TestRefusedReleaseLeavesNothingWithoutAuditLog: two people release the same incident at once.
// The second one is refused, and the exception it had written already does not stay, also in a
// build without the audit log.
func TestRefusedReleaseLeavesNothingWithoutAuditLog(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC().Truncate(time.Millisecond)
	incident := &stored_events.Incident{Incident: decisions.IncidentOfRecord("7K2M-9PQR"), Time: now, Status: "blocked", IP: "203.0.113.7", Site: "shop.example"}
	if err := stored_events.InsertIncident(t.Context(), database, incident); err != nil {
		t.Fatal(err)
	}
	s := &DashboardService{store: database, audit: audit_log.NoAuditLog(database), state: NewDashboardState(), hotPath: knowsNoClient{}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	release := func() error {
		return s.runUnblockTx(t.Context(), r, &unblockPlan{in: incident, now: now, website: incident.Site,
			exception: &store.Exception{IP: incident.IP, Expires: now.Add(time.Hour), Incident: incident.Incident}}, nil)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := release(); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the second release: %v, want %v", err, store.ErrNotFound)
	}
	exceptions, err := database.ActiveExceptions(t.Context(), now)
	if err != nil || len(exceptions) != 1 {
		t.Errorf("%d exceptions, %v, want the one of the first release", len(exceptions), err)
	}
}

// knowsNoClient is a hot path that is asked for the caller of the dashboard only.
type knowsNoClient struct{ hot_path.HotPath }

func (knowsNoClient) ClientOf(*http.Request) clientip.Result { return clientip.Result{} }
