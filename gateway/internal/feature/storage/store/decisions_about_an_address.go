package store

import (
	"context"
)

// DeleteDecisionsAbout deletes what was decided about an address, by a person or by the gateway:
// what the features keep about its client, such as a block, its exceptions, and its entries of
// the allowlist, except those of the configuration. It says how many entries the allowlist
// lost.
func (s *Store) DeleteDecisionsAbout(ctx context.Context, ip string) (ownIPs int, err error) {
	err = s.InTx(ctx, func(ctx context.Context) error {
		tx := s.q(ctx)
		if err := s.deleteRowsOfClient(ctx, ip); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM exceptions WHERE ip = ?", ip); err != nil {
			return err
		}
		r, err := tx.ExecContext(ctx, "DELETE FROM allowlist WHERE ip = ? AND source != 'config'", ip)
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		ownIPs = int(n)
		return bumpAllowVersion(ctx, tx)
	})
	return ownIPs, err
}
