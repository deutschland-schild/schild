// Package dashboard_access is who may log in to the dashboard before it has a
// password: the one-time setup code, and `schild dashboard reset-password`, which works
// on the store while the gateway is stopped too.
package dashboard_access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// Ways a dashboard access reset reached the store (events.AccessReset.Via).
const (
	ViaHostCLI     = "host_cli"
	ViaControlPath = "control_path"
)

var hostUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// hostUserOfEvent returns name when it is a valid host account name for the audit
// event (events.schema.json), else "".
func hostUserOfEvent(name string) string {
	if hostUserRE.MatchString(name) {
		return name
	}
	return ""
}

func normalizeSetupCode(code string) string { return strings.ToUpper(strings.TrimSpace(code)) }

// hashSetupCode is the stored form of a one-time setup code.
func hashSetupCode(code string) []byte {
	sum := sha256.Sum256([]byte(normalizeSetupCode(code)))
	return sum[:]
}

// ResetAccess is `schild dashboard reset-password` (FEAT-12 addendum, ADR-0011) on
// the store: it removes every dashboard user and session, stores the hash of
// a new one-time setup code and writes the audit event
// schild.dashboard.access_reset.v1 in the same transaction. It returns the
// code (to be shown once, never logged or stored in plain) and the written
// event. Events, settings and blocks are not touched.
func ResetAccess(ctx context.Context, st *store.Store, node, via, hostUser string, now time.Time) (string, *stored_events.EventRow, stored_accounts.AccessReset, error) {
	if via != ViaHostCLI && via != ViaControlPath {
		return "", nil, stored_accounts.AccessReset{}, fmt.Errorf("dashboard: unknown reset path %q", via)
	}
	code := newSetupCode()
	var row *stored_events.EventRow
	res, err := stored_accounts.NewStoredAccounts(st).ResetAccess(ctx, hashSetupCode(code), now, func(ctx context.Context, r stored_accounts.AccessReset) error {
		ev := events.New(events.DashboardAccessReset, node, now, events.AccessReset{
			Via: via, UsersRemoved: r.UsersRemoved, SessionsEnded: r.SessionsEnded, HostUser: hostUserOfEvent(hostUser)})
		if err := ev.Validate(); err != nil {
			return fmt.Errorf("dashboard: audit event: %w", err)
		}
		var err error
		if row, err = event_log.RowOf(ev, now, event_log.Index{Summary: "dashboard access reset (" + via + ")"}); err != nil {
			return err
		}
		return stored_events.InsertEvents(ctx, st, []*stored_events.EventRow{row})
	})
	if err != nil {
		return "", nil, res, err
	}
	return code, row, res, nil
}

// ResetAuditEntry is the audit entry of `schild dashboard reset-password`:
// the users and the sessions that were removed, by their number. account is
// the host account as the command saw it. The setup code and its hash are
// no part of it. The numbers stand as removed, so a reset of an access
// without a user (it still replaces the setup code) has its entry too.
func ResetAuditEntry(account string, res stored_accounts.AccessReset) audit_log.AuditEntry {
	return audit_log.AuditEntry{Action: "password.reset", Operation: "cli:dashboard reset-password", Actor: audit_log.CLI(account),
		Before: map[string]any{"users": res.UsersRemoved, "sessions": res.SessionsEnded}}
}

// newSetupCode returns a one-time setup code (printed to the server log).
func newSetupCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	out := make([]byte, 0, 14)
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(c)%len(alphabet)])
	}
	return string(out)
}

// SetupCodeState is the setup code while the dashboard has no password: one made
// at the start, which the log shows, or the hash of the code of a reset, which
// lies in schild.db. It lives as long as the gateway.
type SetupCodeState struct {
	// dependencies
	accounts *stored_accounts.StoredAccounts // nil before Load

	// state
	mu   sync.Mutex
	code string
	hash []byte // of a reset, in place of code
}

// Load takes over the code of a reset, or makes one when there is no user yet. Called
// once, before anybody asks for the code.
func (s *SetupCodeState) Load(ctx context.Context, accounts *stored_accounts.StoredAccounts) {
	s.accounts = accounts
	if !accounts.HasUsers(ctx) && !s.LoadPending(ctx) {
		s.code = newSetupCode()
	}
}

// LoadPending takes over the hash that ResetAccess stored. It reports whether
// there was one.
func (s *SetupCodeState) LoadPending(ctx context.Context) bool {
	h := s.accounts.PendingSetupHash(ctx)
	if h == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hash, s.code = h, ""
	return true
}

// Pending: a reset waits for its new password.
func (s *SetupCodeState) Pending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hash != nil
}

// FirstRunCode is the setup code of the first start while it is still
// valid: empty once a password is set or a reset replaced it by a hash.
func (s *SetupCodeState) FirstRunCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code
}

// Matches checks a setup code: against the code of a reset when one is pending,
// else against the one from the server log.
func (s *SetupCodeState) Matches(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hash != nil {
		return subtle.ConstantTimeCompare(hashSetupCode(code), s.hash) == 1
	}
	return s.code != "" && subtle.ConstantTimeCompare([]byte(normalizeSetupCode(code)), []byte(s.code)) == 1
}

// Used ends the code after the first password is set.
func (s *SetupCodeState) Used(ctx context.Context) error {
	s.mu.Lock()
	s.hash, s.code = nil, ""
	s.mu.Unlock()
	if err := s.accounts.ClearPendingSetup(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// ClearWithUsers drops the code once there are users (logins arrived from the
// cluster). A reset of this moment keeps its code: it removes the users and
// stores its hash in one transaction, and takes the lock after it.
func (s *SetupCodeState) ClearWithUsers(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.accounts.ClearPendingSetupWithUsers(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if s.accounts.HasUsers(ctx) {
		s.hash, s.code = nil, ""
	}
	return nil
}
