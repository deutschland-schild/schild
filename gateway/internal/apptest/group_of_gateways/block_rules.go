//go:build !release

package group_of_gateways

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// agentCall calls the agent API of a node with a new token of the scope.
func (g *GroupNode) AgentCall(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	tok := contractapi.NewToken()
	now := time.Now().UTC()
	if err := apptest.DatabaseOf(g.H.Gateway).AddAgentToken(context.Background(), store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: contractapi.ScopeBlocksWrite,
		Label: "test", Created: now, Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = apptest.AgentListen
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	g.H.Module[*agentapi.AgentAPIService]().Handler(apptest.AgentListen).ServeHTTP(w, r)
	return w
}

// Who decided a kept block, as its row says.
const (
	KeptOwn      = 1
	KeptTaken    = 0
	KeptUnmarked = -1 // a row of the build before the mark
)

// putKept writes kept blocks into the store of a node that is stopped: a
// row that outlived the end of its block, or one of a build before.
func (g *GroupNode) PutKept(t *testing.T, mark int, rows ...events.ActiveBlock) {
	t.Helper()
	st, err := store.Open(filepath.Join(g.Dir, "data", "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	blocks := stored_blocks.NewStoredBlocks(st)
	for _, r := range rows {
		put := blocks.PutTaken
		if mark == KeptOwn {
			put = blocks.Put
		}
		if err := put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if mark == KeptUnmarked {
			if _, err := st.DB().Exec(`UPDATE kept_blocks SET own = -1 WHERE client_key = ?`, r.ClientKey); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// blockAgent sets a block as an agent does, in the engine of the node.
func (g *GroupNode) BlockAgent(ip string, incident decisions.Incident) {
	apptest.BehaviourOf(g.H.Gateway).Engine.SetAgentBlock(behaviour.NewBlock{Client: netip.MustParseAddr(ip), By: decisions.Agent("tok"), NetClass: netclass.Hosting, Duration: 15 * time.Minute, Time: time.Now()}, incident)
}

// endExceptions lets the exceptions of an address run out: over in the
// store, and loaded from it as the gateway does every minute.
func (g *GroupNode) EndExceptions(t *testing.T, ip string) {
	t.Helper()
	ctx := context.Background()
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`UPDATE exceptions SET expires_ms = ? WHERE ip = ?`, time.Now().Add(-time.Minute).UnixMilli(), ip); err != nil {
		t.Fatal(err)
	}
	if err := apptest.ReleasedClientsOf(g.H.Gateway).Reload(ctx); err != nil {
		t.Fatal(err)
	}
}

// agedIncident stores an incident on a node as retention leaves it after
// retention.raw_ip_days: old, and with the address it was shortened to.
func (g *GroupNode) AgedIncident(t *testing.T, incident decisions.Incident, short string, source decisions.Source) {
	t.Helper()
	ctx := context.Background()
	old := time.Now().Add(-time.Duration(g.H.Module[storage.Storage]().Retention().RawIPDays+1) * 24 * time.Hour)
	if err := stored_events.InsertIncident(store.Foreign(ctx), apptest.DatabaseOf(g.H.Gateway), &stored_events.Incident{Incident: incident, Time: old, IP: short, Status: "blocked", Sources: []decisions.Source{source}}); err != nil {
		t.Fatal(err)
	}
	// An incident the node holds already (it took it with the record).
	if _, err := apptest.DatabaseOf(g.H.Gateway).DB().Exec(`UPDATE incidents SET ip = ?, time_ms = ? WHERE incident = ?`, short, old.UnixMilli(), incident); err != nil {
		t.Fatal(err)
	}
}
