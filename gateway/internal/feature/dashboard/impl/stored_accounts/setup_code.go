package stored_accounts

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// dashboardSetupKey keeps the SHA-256 of a pending one-time setup code from
// `schild dashboard reset-password` (FEAT-12 addendum, ADR-0011), so the code
// printed on the host still works after a restart. The code itself is never
// stored.
const dashboardSetupKey = "dashboard_setup_code_v1"

// AccessReset is the result of ResetAccess.
type AccessReset struct {
	UsersRemoved  int
	SessionsEnded int // sessions that had not expired yet
}

// ResetAccess removes every dashboard user and session and stores
// setupHash as the pending setup code, in one transaction. record writes the
// event about it, from the counts and in the same transaction. Events, settings, blocks and
// everything else stay as they are.
func (a *StoredAccounts) ResetAccess(ctx context.Context, setupHash []byte, now time.Time, record func(context.Context, AccessReset) error) (AccessReset, error) {
	var res AccessReset
	if len(setupHash) == 0 {
		return res, errors.New("store: reset without a setup code hash")
	}
	err := a.database.InTx(ctx, func(ctx context.Context) error {
		tx := a.database.Querier(ctx)
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE expires_ms > ?", store.Millis(now)).Scan(&res.SessionsEnded); err != nil {
			return err
		}
		r, err := tx.ExecContext(ctx, "DELETE FROM users")
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		res.UsersRemoved = int(n)
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", dashboardSetupKey, setupHash); err != nil {
			return err
		}
		return record(ctx, res)
	})
	return res, err
}

// PendingSetupHash returns the hash stored by ResetAccess, nil when
// none is pending.
func (a *StoredAccounts) PendingSetupHash(ctx context.Context) []byte {
	v, err := a.database.Get(ctx, dashboardSetupKey)
	if err != nil || len(v) == 0 {
		return nil
	}
	return v
}

// ClearPendingSetup removes the pending setup code hash (it works once).
func (a *StoredAccounts) ClearPendingSetup(ctx context.Context) error {
	_, err := a.database.Querier(ctx).ExecContext(ctx, "DELETE FROM kv WHERE k = ?", dashboardSetupKey)
	return err
}

// ClearPendingSetupWithUsers removes the hash only while there are users: one
// statement, so it never takes the hash of a reset that just removed them.
func (a *StoredAccounts) ClearPendingSetupWithUsers(ctx context.Context) error {
	_, err := a.database.Querier(ctx).ExecContext(ctx, "DELETE FROM kv WHERE k = ? AND EXISTS (SELECT 1 FROM users)", dashboardSetupKey)
	return err
}
