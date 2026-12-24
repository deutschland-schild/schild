package impl

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// TestLoad: the keys last over a start until they are a day old. A gateway of a
// group leaves them to the job of the group even then.
func TestLoad(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	load := func(inGroup bool) *PersistentHumanCheckState {
		t.Helper()
		who := cluster.Identity{}
		if inGroup {
			who.NodeID = "n-0123456789abcdef0123456789abcdef"
		}
		g := NewHumanCheckService(modules.SchildCore{}, NewHumanCheckState())
		if err := test_config.Load(t, g, test_config.Storage(db), test_config.Group(who)); err != nil {
			t.Fatal(err)
		}
		return g.Current()
	}
	first := load(false)
	key := string(first.ClearanceKey)
	if string(load(false).ClearanceKey) != key {
		t.Fatal("the next start has other keys")
	}
	old := first.clone()
	old.KeysRotatedAt = time.Now().Add(-25 * time.Hour)
	b, err := json.Marshal(old)
	if err == nil {
		err = db.Put(t.Context(), StoreKey, b)
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(load(true).ClearanceKey) != key {
		t.Error("a gateway of a group rotated the keys at its start")
	}
	if st := load(false); string(st.ClearanceKey) == key || string(st.PrevClearanceKey) != key {
		t.Error("a gateway alone did not rotate old keys at its start")
	}
}

func TestHasSettings(t *testing.T) {
	g := NewHumanCheckState()
	st := g.Current().clone()
	st.Entries["example.org"] = &humancheck.StoredHumanCheckPolicy{Policy: hc.Policy{Website: "example.org", Mode: hc.ModeAlways}}
	g.PutInForce(st)
	s := NewHumanCheckService(modules.SchildCore{}, g)
	if !s.HasSettings("example.org") || s.HasSettings("other.example") {
		t.Error("the websites with a policy are not named")
	}
}
