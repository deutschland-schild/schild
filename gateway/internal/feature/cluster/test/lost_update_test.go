//go:build !release

package test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// The sync reads a value, puts the entries of another node into it and
// stores the whole value. A change made on this node between the read and
// the write (the dashboard, a command on the host) was written over and
// gone on every node: the marks of the node said the entry never was.
func TestAChangeMadeWhileTheSyncWritesAValueIsKept(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	const key = "lost_update_v1"
	put := func(g *group_of_gateways.GroupNode, v string) {
		if err := apptest.DatabaseOf(g.H.Gateway).Put(ctx, key, []byte(v)); err != nil {
			t.Error(err)
		}
	}
	put(a, `{"x":1,"y":1}`)
	b.H.WaitFor("web-2 holds the value of web-1", func() bool { return apptest.SameJSON(kvOf(b, key), `{"x":1,"y":1}`) })

	// web-2 is about to write the change of web-1 when a field is set on it.
	var ran atomic.Int32
	group_of_gateways.StateOf(b.H).BeforeSharedWrite(func(thing string) {
		if strings.HasSuffix(thing, "/"+key) && ran.Add(1) == 1 {
			put(b, `{"x":1,"y":1,"z":3}`)
		}
	})
	put(a, `{"x":2,"y":1}`)

	want := `{"x":2,"y":1,"z":3}`
	for _, g := range []*group_of_gateways.GroupNode{b, a} {
		g.H.WaitFor(g.Name+" holds the change of web-1 and the one made on web-2 meanwhile", func() bool { return apptest.SameJSON(kvOf(g, key), want) })
	}
	if ran.Load() == 0 {
		t.Fatal("the sync of web-2 never wrote the value: the test did not reach the moment it is about")
	}
}

// The same for a table the group shares: the sync replaces its rows as a
// whole, and a row written meanwhile was gone.
func TestARowWrittenWhileTheSyncReplacesATableIsKept(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()
	add := func(g *group_of_gateways.GroupNode, id, ip string) {
		e := &store.AllowEntry{ID: id, IP: ip, Level: allow.NoBlock, Expires: allow.Never, CreatedAt: time.Now(), Source: author.Dashboard}
		if err := apptest.DatabaseOf(g.H.Gateway).AddAllow(ctx, e); err != nil {
			t.Error(err)
		}
	}
	holds := func(g *group_of_gateways.GroupNode, ids ...string) bool {
		rows, err := apptest.DatabaseOf(g.H.Gateway).ListAllow(ctx)
		if err != nil {
			return false
		}
		have := map[string]bool{}
		for _, r := range rows {
			have[r.ID] = true
		}
		for _, id := range ids {
			if !have[id] {
				return false
			}
		}
		return true
	}
	add(a, "al_first", "198.51.100.1")
	b.H.WaitFor("web-2 holds the entry of web-1", func() bool { return holds(b, "al_first") })

	var ran atomic.Int32
	group_of_gateways.StateOf(b.H).BeforeSharedWrite(func(thing string) {
		if strings.HasSuffix(thing, "/allowlist") && ran.Add(1) == 1 {
			add(b, "al_meanwhile", "198.51.100.3")
		}
	})
	add(a, "al_second", "198.51.100.2")

	for _, g := range []*group_of_gateways.GroupNode{b, a} {
		g.H.WaitFor(g.Name+" holds the entries of web-1 and the one made on web-2 meanwhile", func() bool {
			return holds(g, "al_first", "al_second", "al_meanwhile")
		})
	}
	if ran.Load() == 0 {
		t.Fatal("the sync of web-2 never replaced the table: the test did not reach the moment it is about")
	}
}
