// Package stored_accounts is who may log in to the dashboard, as it lies in schild.db: the
// accounts, their sessions, and the code of a reset that nobody has used yet.
// dashboard_tables defines the tables.
package stored_accounts

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// StoredAccounts reads and writes them. In a context of store.InTx every call is part of
// that transaction.
type StoredAccounts struct {
	database *store.Store
}

func NewStoredAccounts(database *store.Store) *StoredAccounts {
	return &StoredAccounts{database: database}
}

// User is a dashboard user.
type User struct {
	Name string
	Hash string
	Role string
}

// GetUser loads a user.
func (a *StoredAccounts) GetUser(ctx context.Context, name string) (*User, error) {
	var u User
	err := a.database.Querier(ctx).QueryRowContext(ctx, "SELECT name, hash, role FROM users WHERE name = ?", name).Scan(&u.Name, &u.Hash, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return &u, err
}

// HasUsers reports whether any password is set.
func (a *StoredAccounts) HasUsers(ctx context.Context) bool {
	var n int
	_ = a.database.Querier(ctx).QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n > 0
}

// CreateFirstUser inserts the first admin only if no user exists yet.
func (a *StoredAccounts) CreateFirstUser(ctx context.Context, u User) error {
	r, err := a.database.Querier(ctx).ExecContext(ctx, "INSERT INTO users(name, hash, role, created_ms) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)",
		u.Name, u.Hash, u.Role, store.Millis(time.Now()))
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("store: a user exists already")
	}
	return nil
}

// SetPassword replaces a user's hash and ends all of their sessions.
func (a *StoredAccounts) SetPassword(ctx context.Context, name, hash string) error {
	return a.database.InTx(ctx, func(ctx context.Context) error {
		if _, err := a.database.Querier(ctx).ExecContext(ctx, "UPDATE users SET hash = ? WHERE name = ?", hash, name); err != nil {
			return err
		}
		_, err := a.database.Querier(ctx).ExecContext(ctx, "DELETE FROM sessions WHERE user = ?", name)
		return err
	})
}

// Session is a dashboard session.
type Session struct {
	TokenHash string
	User      string
	CSRF      string
	Created   time.Time
	Expires   time.Time
}

// CreateSession stores a session.
func (a *StoredAccounts) CreateSession(ctx context.Context, se Session) error {
	_, err := a.database.Querier(ctx).ExecContext(ctx, "INSERT INTO sessions(token_hash, user, csrf, created_ms, expires_ms) VALUES(?,?,?,?,?)",
		se.TokenHash, se.User, se.CSRF, store.Millis(se.Created), store.Millis(se.Expires))
	return err
}

// clocksApart is how far the clocks of two gateways of a group may differ, on both sides.
const clocksApart = 2 * time.Minute

// GetSession loads an unexpired session. One of a user who was deleted is none, also when the
// name was given to a new user since: a login on a gateway that was cut off from its group
// reaches this one after the deletion.
func (a *StoredAccounts) GetSession(ctx context.Context, tokenHash string, now time.Time) (*Session, error) {
	var se Session
	var c, e int64
	err := a.database.Querier(ctx).QueryRowContext(ctx, "SELECT token_hash, user, csrf, created_ms, expires_ms FROM sessions WHERE token_hash = ? AND expires_ms > ? AND EXISTS (SELECT 1 FROM users WHERE users.name = sessions.user AND users.created_ms <= sessions.created_ms + ?)",
		tokenHash, store.Millis(now), clocksApart.Milliseconds()).Scan(&se.TokenHash, &se.User, &se.CSRF, &c, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	se.Created, se.Expires = store.FromMillis(c), store.FromMillis(e)
	return &se, nil
}

// DeleteSession ends a session.
func (a *StoredAccounts) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := a.database.Querier(ctx).ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	return err
}
