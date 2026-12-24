package for_cluster

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// smallRing takes room requests of another gateway, then its disk is behind.
type smallRing struct {
	monitoring.SharesRequests
	room  int
	taken []reqring.RequestEntry
}

func (r *smallRing) AddForeignWait(_ context.Context, rows []reqring.RequestEntry) int {
	n := min(len(rows), r.room)
	r.taken = append(r.taken, rows[:n]...)
	return n
}

func (r *smallRing) Served(after uint64, _, _ int) (rows []reqring.RequestEntry, first, next uint64) {
	return nil, 1, after
}

func neverErased(netip.Addr) (at time.Time, erased bool) { return at, false }

func requestExchangeOf(ring monitoring.SharesRequests) *RequestExchange {
	return NewRequestExchange(ring, func() time.Duration { return time.Hour })
}

// TestStoreNamesWhereToGoOn: what the disk did not take is asked for again, and what this
// gateway leaves out is not.
func TestStoreNamesWhereToGoOn(t *testing.T) {
	t.Parallel()
	const after, next = 10, 13
	now := time.Now().UnixMilli()
	client := netip.MustParseAddr("203.0.113.7")
	numbered := []reqring.RequestEntry{{Seq: 11, T: now, Client: client}, {Seq: 12, T: now, Client: client}, {Seq: 13, T: now, Client: client}}
	noNumbers := []reqring.RequestEntry{{T: now, Client: client}, {T: now, Client: client}}
	withTooOld := []reqring.RequestEntry{{Seq: 11, T: now, Client: client}, {Seq: 12, T: now - 2*time.Hour.Milliseconds(), Client: client}}
	for _, c := range []struct {
		name     string
		rows     []reqring.RequestEntry
		room     int
		stored   int
		cursor   uint64
		complete bool
	}{
		{"all of them", numbered, 9, 3, next, true},
		{"some of them", numbered, 2, 2, 12, false},
		{"none of them", numbered, 0, 0, after, false},
		{"one is too old", withTooOld, 9, 1, next, true},
		{"a build before the numbers", noNumbers, 1, 1, next, false},
	} {
		ring := &smallRing{room: c.room}
		received := &ReceivedRequests{exchange: requestExchangeOf(ring), Rows: append([]reqring.RequestEntry(nil), c.rows...)}
		stored, cursor, complete := received.Store(t.Context(), after, next, neverErased)
		if stored != c.stored || cursor != c.cursor || complete != c.complete || len(ring.taken) != c.stored {
			t.Errorf("%s: stored %d (%d in the ring), go on at %d, complete %v", c.name, stored, len(ring.taken), cursor, complete)
		}
	}
}

// TestNoRequestsInBothForms: an earlier build reads the list, so it must be there when it is
// empty. An answer without the field is one without requests.
func TestNoRequestsInBothForms(t *testing.T) {
	t.Parallel()
	exchange := requestExchangeOf(&smallRing{})
	for _, compact := range []bool{false, true} {
		served, err := exchange.RequestsAfter(4, 100, 1<<20, compact)
		if err != nil || served.Count != 0 || served.First != 1 || served.Next != 4 {
			t.Fatalf("compact %v: %+v, %v", compact, served, err)
		}
		if !compact && string(served.Rows) != "[]" {
			t.Errorf("no requests are %q", served.Rows)
		}
		if received, err := exchange.ReadRequests(served.Rows, compact, 100); err != nil || received.Len() != 0 {
			t.Errorf("compact %v: %v", compact, err)
		}
	}
	if received, err := exchange.ReadRequests(nil, false, 100); err != nil || received.Len() != 0 {
		t.Errorf("an answer without the field: %v", err)
	}
}
