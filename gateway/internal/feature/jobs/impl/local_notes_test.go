package impl

import (
	"log/slog"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// A value that cannot be decoded is kept as a copy and the notes start
// again, so the tasks run on. A store that cannot be read keeps Put from
// writing over notes it did not see.
func TestLocalJobsUnreadableState(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	j := &localNotes{store: st, log: slog.New(slog.DiscardHandler)}
	for _, bad := range []string{"{", "null", "[]"} {
		if err := st.Put(t.Context(), localNotesKey, []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if err := j.Put("next", time.Now(), time.Time{}); err != nil {
			t.Fatalf("%q: tasks stay stopped: %v", bad, err)
		}
		if _, ok := j.Get("next"); !ok {
			t.Fatalf("%q: note not written", bad)
		}
		kept, err := st.Get(t.Context(), localNotesUnreadableKey)
		if err != nil || string(kept) != bad {
			t.Fatalf("%q: copy is %q, %v", bad, kept, err)
		}
	}
	if err := j.Put("other", time.Now(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := j.Put("next", time.Now(), time.Time{}); err == nil {
		t.Fatal("a store that cannot be read was written")
	}
	if _, ok := j.Get("next"); ok {
		t.Fatal("a store that cannot be read gave a note")
	}
}
