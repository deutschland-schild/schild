package dashboard_access

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A reset on the host next to logins that arrive from the cluster: the code
// the reset shows works whenever it left no user behind, in the running
// gateway and, by its stored hash, after a restart.
func TestResetNextToTakenLoginsKeepsItsCode(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	s := new(SetupCodeState)
	accounts := stored_accounts.NewStoredAccounts(st)
	s.Load(ctx, accounts)
	// As the control path of the gateway does it.
	reset := func() (string, error) {
		code, _, _, err := ResetAccess(ctx, st, "test-node", ViaControlPath, "op", time.Now())
		if err == nil && !s.LoadPending(ctx) {
			err = errors.New("the new code is not in the store")
		}
		return code, err
	}
	var memory, stored int
	const n = 300
	for range n {
		if err := accounts.ClearPendingSetup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := accounts.CreateFirstUser(ctx, stored_accounts.User{Name: "admin", Hash: "x", Role: "admin"}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.ClearWithUsers(ctx)
		}()
		code, err := reset()
		if err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if accounts.HasUsers(ctx) {
			t.Fatal("the reset left a user")
		}
		if !s.Matches(code) {
			memory++
		}
		if accounts.PendingSetupHash(ctx) == nil {
			stored++
		}
	}
	if memory+stored > 0 {
		t.Errorf("of %d resets the code of %d does not work, the hash of %d is gone", n, memory, stored)
	}
	// Without users a code of a reset stays.
	code, err := reset()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ClearWithUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if !s.Matches(code) {
		t.Error("the code of a reset is gone although there are no users")
	}
	// Once there are users the code is gone, in both places.
	if err := accounts.CreateFirstUser(ctx, stored_accounts.User{Name: "admin", Hash: "x", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearWithUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Pending() || accounts.PendingSetupHash(ctx) != nil {
		t.Error("the code of a reset is still there although users arrived")
	}
}

// The event takes a host account only as its contract knows it. The audit entry has it as
// it is.
func TestHostUser(t *testing.T) {
	for account, want := range map[string]string{"deploy": "deploy", "martin": "martin", "Not Valid": "", "root": "root"} {
		if got := hostUserOfEvent(account); got != want {
			t.Errorf("%q: %q, want %q", account, got, want)
		}
	}
}
