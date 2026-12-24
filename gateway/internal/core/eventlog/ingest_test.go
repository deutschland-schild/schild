package eventlog

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

func TestIngestNotifiesOnlyNewCommittedEvents(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := New(st, "test", nil, nil)
	ch, stop := l.Bus().Subscribe()
	defer stop()
	row := func(id string) *store.EventRow {
		return &store.EventRow{ID: id, Time: time.Now(), Type: "schild.request.evaluated.v1", Body: []byte("{}")}
	}
	check := func(want bool) {
		t.Helper()
		select {
		case <-ch:
			if !want {
				t.Fatal("unexpected notification")
			}
		default:
			if want {
				t.Fatal("missing notification")
			}
		}
	}
	rows := []*store.EventRow{row("a"), row("b"), row("a")}
	if err := l.Ingest(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	check(true)
	if rows[0].Seq == 0 || rows[1].Seq <= rows[0].Seq || rows[2].Seq != 0 {
		t.Fatal("invalid sequence numbers")
	}
	if err := l.Ingest(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	check(false)
	rollback := errors.New("rollback")
	err = st.InTx(t.Context(), func(ctx context.Context) error {
		if err := l.Ingest(ctx, []*store.EventRow{row("c")}); err != nil {
			return err
		}
		check(false)
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	check(false)
	if err := st.InTx(t.Context(), func(ctx context.Context) error {
		err := l.Ingest(ctx, []*store.EventRow{row("c")})
		check(false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check(true)
}
