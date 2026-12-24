//go:build !release

package core_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// TestCoreWithoutTheAllowlist: a gateway without the module knows no own
// address. The entry of the harness has no effect, and "Freigeben" with
// allow_ip releases the client without an entry.
func TestCoreWithoutTheAllowlist(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{CoreOnly: true})
	h.Login()
	const own = "192.0.2.10" // on the allowlist of every harness
	if r := h.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", own, "", ""); r.StatusCode != 403 {
		t.Fatalf("an attack: %d, want 403", r.StatusCode)
	}
	if code, b := h.API("GET", "/allowlist", nil); code != 404 {
		t.Errorf("GET /allowlist: %d %s", code, b)
	}
	h.Flush()
	rows, _, err := stored_events.ListEvents(context.Background(), apptest.DatabaseOf(h.Gateway), stored_events.EventFilter{IP: own}, 0, 10)
	if err != nil || len(rows) == 0 || rows[0].Incident == "" {
		t.Fatalf("no incident: %v", err)
	}
	code, b := h.API("POST", "/incidents/"+rows[0].Incident+"/unblock", map[string]any{"allow_ip": true})
	var out struct {
		Status         string  `json:"status"`
		AllowlistEntry *string `json:"allowlist_entry"`
	}
	if err := json.Unmarshal(b, &out); err != nil || code != 200 || out.Status != "unblocked" || out.AllowlistEntry != nil && *out.AllowlistEntry != "" {
		t.Fatalf("Freigeben: %d %s", code, b)
	}
	if !apptest.ReleasedClientsOf(h.Gateway).Running(netip.MustParseAddr(own), time.Now()) {
		t.Error("the client is not released")
	}
	if entries, err := apptest.DatabaseOf(h.Gateway).ListAllow(context.Background()); err != nil || len(entries) != 0 {
		t.Errorf("entries of the allowlist: %v %v", entries, err)
	}
}
