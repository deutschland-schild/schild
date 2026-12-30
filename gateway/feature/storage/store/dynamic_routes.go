package store

import (
	"context"
	"database/sql"
	"errors"
)

// The websites that are added while the gateway runs (feature/dynamic_routes).
//
// place is the order of the routes: when two share a host, the first one is loaded.
// hand_over marks a route that was set while the gateway had no group.
const dynamicRoutesMigration = `
CREATE TABLE dynamic_routes (
  id TEXT PRIMARY KEY,
  place INTEGER NOT NULL,
  route TEXT NOT NULL,
  hand_over INTEGER NOT NULL
);
`

// DynamicRoute is a route as it is stored. The store does not look into it.
type DynamicRoute struct {
	ID    string
	Route []byte // JSON
	// HandOver: the group of this gateway does not know the route yet.
	HandOver bool
}

// DynamicRoutes returns the routes in their order.
func (s *Store) DynamicRoutes(ctx context.Context) ([]DynamicRoute, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT id, route, hand_over FROM dynamic_routes ORDER BY place`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []DynamicRoute
	for rows.Next() {
		var r DynamicRoute
		if err := rows.Scan(&r.ID, &r.Route, &r.HandOver); err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, rows.Err()
}

// ReplaceDynamicRoutes stores all in the place of what the table holds, in one step that
// lasts over a power loss.
func (s *Store) ReplaceDynamicRoutes(ctx context.Context, all []DynamicRoute) error {
	return s.replaceDynamicRoutes(ctx, all, (*sql.Tx).Commit)
}

// CanReplaceDynamicRoutes writes all and takes it back. It returns the error that
// ReplaceDynamicRoutes would meet, as far as a write shows it before the commit.
func (s *Store) CanReplaceDynamicRoutes(ctx context.Context, all []DynamicRoute) error {
	return s.replaceDynamicRoutes(ctx, all, (*sql.Tx).Rollback)
}

func (s *Store) replaceDynamicRoutes(ctx context.Context, all []DynamicRoute, end func(*sql.Tx) error) (err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The other tables may lose their last writes when the power fails (NORMAL). Who sets a
	// route is told that it is stored.
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return err
	}
	defer func() {
		_, resetErr := conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA synchronous = NORMAL`)
		err = errors.Join(err, resetErr)
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM dynamic_routes`); err != nil {
		return err
	}
	for i, r := range all {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dynamic_routes(id, place, route, hand_over) VALUES(?, ?, ?, ?)`, r.ID, i, string(r.Route), r.HandOver); err != nil {
			return err
		}
	}
	return end(tx)
}
