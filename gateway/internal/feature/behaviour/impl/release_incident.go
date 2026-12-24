package impl

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/for_integration_api"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func (m *BehaviourService) IntegrationEndpoints() []integrationapi.Endpoint {
	return for_integration_api.Endpoints(m)
}

// ReleaseIncident finds nothing when the incident belongs to another website.
//
// The lift and its audit entry are one change, written before the block
// ends: a node of a group notes the lift for the group in the same
// transaction (store/outbox.go), and when the entry cannot be written the
// block keeps running. The reason travels in the origin of ctx.
func (m *BehaviourService) ReleaseIncident(ctx context.Context, website, incident string) (found, released bool, err error) {
	inc, err := m.store.GetIncident(ctx, incident)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	// Verify the incident belongs to this website via its event.
	ev, err := m.store.GetEvent(ctx, inc.EventID)
	if err != nil || ev.Site != website {
		return false, false, nil
	}
	// Check if the block runs, on this node or in the group.
	if _, live := m.OfIncident(incident); !live {
		return true, false, nil
	}
	// Only automatic blocks can be released via blocks:release.
	sources := inc.Sources
	if key, ok := m.Engine.IncidentKey(incident); ok {
		if run, ok := m.Engine.ActiveBlock(key.Addr()); ok && run.Incident == incident {
			sources = append(slices.Clone(sources), run.Source())
		}
	}
	if !automaticBlock(sources) {
		return true, false, nil
	}
	client := inc.IP
	if addr, err := netip.ParseAddr(client); err == nil {
		client = addr.Unmap().String()
	}
	now := time.Now().UTC()
	released, err = m.Lift(incident, func() error {
		return m.core.Audit.Change(ctx, auditlog.One("block.lift", incident, website, map[string]any{"client": client}, nil),
			func(ctx context.Context) error { return m.store.NoteLifts(ctx, now, incident) })
	})
	return true, released, err
}

// automaticBlock reports whether the decision sources of an incident name a
// block of a scenario and no block a person or an agent set. The sources
// decide, not the reason: the reason is text for a reader.
func automaticBlock(sources []string) bool {
	automatic := false
	for _, s := range sources {
		if behaviour.BlockIsManual(s) {
			return false
		}
		automatic = automatic || strings.HasPrefix(s, "behaviour:")
	}
	return automatic
}
