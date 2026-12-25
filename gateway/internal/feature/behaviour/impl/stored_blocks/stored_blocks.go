// Package stored_blocks is the blocks of behaviour that schild.db keeps: those over 24 h (7 days
// for data-centre addresses that come back), with their expiry (FEAT-05 amendment, 2026-10-29).
// They are reloaded at the start, so a restart never ends them early. A row goes when the
// block ends or is released, or when the address is deleted (Art. 17 GDPR) or allowlisted.
// behaviour_tables defines the table.
package stored_blocks

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// StoredBlocks reads and writes them.
type StoredBlocks struct {
	database *store.Store
}

func NewStoredBlocks(database *store.Store) *StoredBlocks { return &StoredBlocks{database: database} }

// Put keeps (or replaces) the block of one client key, as one this
// gateway decided.
func (b *StoredBlocks) Put(ctx context.Context, block events.ActiveBlock) error {
	return b.put(ctx, block, true)
}

// PutTaken keeps a block a node took from its group: another node
// decided it, and this one never writes it to the group as its own.
func (b *StoredBlocks) PutTaken(ctx context.Context, block events.ActiveBlock) error {
	return b.put(ctx, block, false)
}

func (b *StoredBlocks) put(ctx context.Context, block events.ActiveBlock, own bool) error {
	since, err := time.Parse(time.RFC3339, block.Since)
	if err != nil {
		return err
	}
	until, err := time.Parse(time.RFC3339, block.Until)
	if err != nil {
		return err
	}
	_, err = b.database.Querier(ctx).ExecContext(ctx, `INSERT OR REPLACE INTO kept_blocks(client_key, key_bits, net_class, source, level, duration_s, since_ms, until_ms, incident, own)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, block.ClientKey, block.KeyBits, block.NetClass, block.Source, block.Level, block.DurationS, store.Millis(since), store.Millis(until), block.Incident, own)
	return err
}

// Taken returns the client keys of the kept blocks another node of
// the group decided: those this node took from its group. Every other row
// is a decision of this gateway, also one that does not say (own = -1, a
// row of a build before the mark).
func (b *StoredBlocks) Taken(ctx context.Context) ([]string, error) {
	rows, err := b.database.Querier(ctx).QueryContext(ctx, `SELECT client_key FROM kept_blocks WHERE own = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Delete removes the kept block of a client key.
func (b *StoredBlocks) Delete(ctx context.Context, clientKey string) error {
	_, err := b.database.Querier(ctx).ExecContext(ctx, `DELETE FROM kept_blocks WHERE client_key = ?`, clientKey)
	return err
}

// List returns every kept block (also ended ones; the caller drops
// those).
func (b *StoredBlocks) List(ctx context.Context) ([]events.ActiveBlock, error) {
	rows, err := b.database.Querier(ctx).QueryContext(ctx, `SELECT client_key, key_bits, net_class, source, level, duration_s, since_ms, until_ms, incident FROM kept_blocks ORDER BY until_ms`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []events.ActiveBlock
	for rows.Next() {
		var block events.ActiveBlock
		var since, until int64
		if err := rows.Scan(&block.ClientKey, &block.KeyBits, &block.NetClass, &block.Source, &block.Level, &block.DurationS, &since, &until, &block.Incident); err != nil {
			return nil, err
		}
		block.Since = time.UnixMilli(since).UTC().Format(time.RFC3339)
		block.Until = time.UnixMilli(until).UTC().Format(time.RFC3339)
		out = append(out, block)
	}
	return out, rows.Err()
}
