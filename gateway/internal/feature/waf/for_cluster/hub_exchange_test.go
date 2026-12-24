package for_cluster

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// resetHub notes the resets of the rules.
type resetHub struct {
	HubOfGroup
	onReset  func(at time.Time)
	followed []time.Time
}

func (h *resetHub) SetOnReset(f func(at time.Time)) { h.onReset = f }

func (h *resetHub) ResetOfGroup(_ context.Context, at time.Time) error {
	h.followed = append(h.followed, at)
	return nil
}

// TestResetHoldsForTheGroup: a reset here is stored where the group shares it. A gateway
// follows the reset of another one, also when it was off meanwhile and finds it at its start.
func TestResetHoldsForTheGroup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	here := &resetHub{}
	first := NewHubExchange(slog.New(slog.DiscardHandler))
	first.Use(here, st)
	first.GroupExchange().Begin(ctx, nil)
	if len(here.followed) != 0 {
		t.Fatalf("followed %v before any reset", here.followed)
	}
	here.onReset(at)

	other := &resetHub{}
	exchange := NewHubExchange(slog.New(slog.DiscardHandler))
	exchange.Use(other, st)
	exchange.GroupExchange().Begin(ctx, nil)
	followed := exchange.FollowedKeys()[0]
	stored, err := st.Get(ctx, followed.Key)
	if err != nil {
		t.Fatal(err)
	}
	followed.Follow(ctx, stored)
	followed.Follow(ctx, nil) // the key was removed
	if len(other.followed) != 2 || !other.followed[0].Equal(at) || !other.followed[1].Equal(at) {
		t.Errorf("followed %v, want %v at the start and once more", other.followed, at)
	}
}
