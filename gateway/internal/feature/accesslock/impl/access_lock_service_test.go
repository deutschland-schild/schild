//go:build !release

package impl_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
)

// Between PauseChanges and ResumeChanges every change waits, one that comes from the group
// too. None is refused, and requests are answered as before.
func TestChangesOfALockWaitWhilePaused(t *testing.T) {
	const website, visitor = "default", "203.0.113.5"
	h := apptest.New(t, apptest.Options{})
	locks := h.Module[*impl.AccessLockService]()
	password := "korrekt-pferd"
	// In this order: each finds what the one before has left.
	for _, c := range []struct {
		name          string
		change        func() error
		before, after int // the status a visitor gets
	}{
		{"set an access lock", func() error {
			_, err := locks.SetAccess(t.Context(), website, accesslock.AccessLockChange{
				Protection: access.Protection{Scope: access.ScopeSite}, Password: &password, Actor: author.CLI})
			return err
		}, http.StatusOK, http.StatusServiceUnavailable},
		{"remove it", func() error {
			_, err := locks.RemoveAccess(t.Context(), website, author.CLI, "")
			return err
		}, http.StatusServiceUnavailable, http.StatusOK},
		{"maintenance mode on", func() error {
			_, err := locks.SetMaintenance(t.Context(), website, true, "", author.CLI, "")
			return err
		}, http.StatusOK, http.StatusServiceUnavailable},
		{"the group has no lock", func() error {
			stored, err := apptest.DatabaseOf(h.Gateway).Get(t.Context(), impl.StoreKey)
			if err != nil {
				return err
			}
			return locks.SharedValues()[0].Take(t.Context(), stored, nil)
		}, http.StatusServiceUnavailable, http.StatusOK},
	} {
		visit := func(when string, want int) {
			t.Helper()
			if got := h.Visit("GET", "/", visitor, "", "").StatusCode; got != want {
				t.Errorf("%s, %s: %d, want %d", c.name, when, got, want)
			}
		}
		locks.PauseChanges()
		done := make(chan error, 1)
		go func() { done <- c.change() }()
		select {
		case err := <-done:
			t.Fatalf("%s: did not wait: %v", c.name, err)
		case <-time.After(100 * time.Millisecond):
		}
		visit("while paused", c.before)
		locks.ResumeChanges()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: still waits after the pause", c.name)
		}
		visit("afterwards", c.after)
	}
}
