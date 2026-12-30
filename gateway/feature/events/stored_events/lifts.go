package stored_events

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// LiftIncidents stores the incidents of lifted blocks as unblocked, and notes the lift of each
// for the group, in one transaction: the release of an address, the lift of an agent. An
// incident the node does not hold is lifted all the same; the group knows a block by its number.
// A single gateway notes nothing and changes nothing here: the end of its
// blocks reaches its incidents as before (Sink.Ended of the engine).
func LiftIncidents(ctx context.Context, db *store.Store, at time.Time, incidents ...decisions.Incident) error {
	if len(incidents) == 0 || !db.SharesLifts() {
		return nil
	}
	return db.InTx(ctx, func(ctx context.Context) error {
		changed, err := markUnblocked(ctx, db, at, incidents...)
		if err != nil {
			return err
		}
		if changed > 0 {
			db.NoteWritten(ctx, 0)
		}
		return db.NoteLiftsForGroup(ctx, at, incidents...)
	})
}

// markUnblocked says how many of the incidents were blocked until now.
func markUnblocked(ctx context.Context, db *store.Store, at time.Time, incidents ...decisions.Incident) (changed int64, err error) {
	if !hasTables(db) {
		return 0, nil
	}
	for _, incident := range incidents {
		r, err := db.Querier(ctx).ExecContext(ctx, `UPDATE incidents SET status = 'unblocked', unblocked_ms = ? WHERE incident = ? AND status = 'blocked'`, store.Millis(at), incident)
		if err != nil {
			return changed, err
		}
		n, _ := r.RowsAffected()
		changed += n
	}
	return changed, nil
}

// Unblock is the unblock of an incident a person made.
type Unblock struct {
	Incident decisions.Incident
	At       time.Time
	// AllowEntry is the allowlist entry made with the unblock ("" none).
	AllowEntry string
	// Live: the block of the incident runs, on this node or in the group,
	// although the incident reads unblocked (an allowlist entry ended it
	// for a while). Then the unblock holds whatever the row says.
	Live bool
	// Lift: the incident has a block, so its lift is noted for the group.
	// The incident of a single refused request has none, and no lift.
	Lift bool
	// Others are the incidents of the other blocks the node holds for the
	// same client: a person who releases means the client, so each of them
	// is lifted with this one and stored as unblocked.
	Others []decisions.Incident
}

// MarkUnblockedLift records the unblock a person made, as MarkUnblocked
// does, and notes the lifts for the group in the same transaction. An
// incident that the end of its block marked unblocked already (the
// allowlist entry of the same request ended the block first, Sink.Ended of
// the engine) takes the reference to that entry instead, as setUnblockRefs
// does. ErrNotFound: the incident is not blocked, takes no reference and
// is not live. The reference to the allowlist entry is for the incident
// that was clicked alone.
func MarkUnblockedLift(ctx context.Context, db *store.Store, u Unblock) error {
	return db.InTx(ctx, func(ctx context.Context) error {
		err := MarkUnblocked(ctx, db, u.Incident, u.At, u.AllowEntry)
		if errors.Is(err, store.ErrNotFound) && u.AllowEntry != "" {
			err = setUnblockRefs(ctx, db, u.Incident, u.AllowEntry)
		}
		if err != nil && !(errors.Is(err, store.ErrNotFound) && u.Live) {
			return err
		}
		if !u.Lift {
			return nil
		}
		changed, err := markUnblocked(ctx, db, u.At, u.Others...)
		if err != nil {
			return err
		}
		if changed > 0 {
			db.NoteWritten(ctx, 0)
		}
		return db.NoteLiftsForGroup(ctx, u.At, append([]decisions.Incident{u.Incident}, u.Others...)...)
	})
}
