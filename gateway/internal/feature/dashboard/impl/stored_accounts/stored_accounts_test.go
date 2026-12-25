package stored_accounts

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func TestUsersSessions(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewStoredAccounts(st)
	ctx := context.Background()
	if s.HasUsers(ctx) {
		t.Fatal("fresh db has users")
	}
	if err := s.CreateFirstUser(ctx, User{Name: "admin", Hash: "h", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateFirstUser(ctx, User{Name: "evil", Hash: "h", Role: "admin"}); err == nil {
		t.Fatal("second first user must fail")
	}
	now := time.Now()
	_ = s.CreateSession(ctx, Session{TokenHash: "t", User: "admin", CSRF: "c", Created: now, Expires: now.Add(time.Hour)})
	if _, err := s.GetSession(ctx, "t", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "t", now.Add(2*time.Hour)); err != store.ErrNotFound {
		t.Fatal("expired session returned")
	}
	_ = s.SetPassword(ctx, "admin", "h2")
	if _, err := s.GetSession(ctx, "t", now); err != store.ErrNotFound {
		t.Fatal("password change must end sessions")
	}
}
