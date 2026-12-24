//go:build !release

package core_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/core"
)

// Every record of class routes a gateway writes is a record as
// contracts/cluster.md section 4a has it: the reader of the contract takes
// it (contract.DecodeRoute, and Roster.Check with the members of the group).
// The kinds a gateway writes: the handover of a route it held before it had
// a group, a route set by a call, its change, the largest route the bounds
// allow, and a removal. A record the reader refuses would be refused for
// good by every other gateway, and the two would hold different routes.
func TestEveryRouteRecordAGatewayWritesPassesTheReader(t *testing.T) {
	core.Parallel(t)
	gws := routeGateways(newGroup(t, "web-1", "web-2"))
	a, b := gws[0], gws[1]
	soloRoutes(t, a, testRoute("old", "http://127.0.0.1:9001"))
	a.start(t)
	a.h.WaitFor("the mesh of web-1 listens", func() bool { return nodeOf(a.h).Addr() != "" })
	b.start(t)
	inService(t, a.groupNode, b.groupNode)

	// read pushes the record that is the state of a route on the gateway
	// that wrote it through the reader, and waits until the other gateway
	// holds the same record: its mesh took it.
	read := func(kind string, writer, other *routeGateway, id string, removal bool) *contract.Record {
		t.Helper()
		node := nodeOf(writer.h)
		var rec *contract.Record
		writer.h.WaitFor("the record of "+id+" ("+kind+") on "+writer.name, func() bool {
			r, err := node.Get(contract.ClassRoutes, id)
			if err != nil || r == nil || r.Deleted != removal || r.Origin != node.ID() {
				return false
			}
			rec = r
			return true
		})
		members, err := node.State(contract.ClassMembers)
		if err != nil {
			t.Fatal(err)
		}
		roster := contract.NewRoster(node.Group())
		for _, m := range members {
			roster.Set(m)
		}
		if err := roster.Check(rec, time.Now()); err != nil {
			t.Errorf("%s: Roster.Check refuses the record a gateway wrote: %v (%+v)", kind, err, rec)
		}
		rt, err := contract.DecodeRoute(rec)
		switch {
		case err != nil:
			t.Errorf("%s: DecodeRoute refuses the record a gateway wrote: %v (%+v)", kind, err, rec)
		case removal && (rt != nil || rec.Data != "" || rec.Expires == ""):
			t.Errorf("%s: a removal has no data and an expires: %+v", kind, rec)
		case !removal && (rt == nil || rt.ID != id || rec.Expires != ""):
			t.Errorf("%s: a route has its data and no expires: %+v", kind, rec)
		}
		if removal {
			// 30 days after the wall part of the record's own clock, cut to
			// whole seconds.
			if want := contract.TimeText(contract.HLCTime(rec.HLC).Add(contract.RouteTombstoneKeep)); rec.Expires != want {
				t.Errorf("%s: expires %s, want %s (30 days after the clock of the record)", kind, rec.Expires, want)
			}
		} else if p, err := rec.Payload(); err != nil || len(p) > routes.MaxEncodedLen {
			t.Errorf("%s: the data of the record has %d bytes, more than %d (%v)", kind, len(p), routes.MaxEncodedLen, err)
		}
		other.h.WaitFor(other.name+" took the record of "+id+" ("+kind+")", func() bool {
			r, err := nodeOf(other.h).Get(contract.ClassRoutes, id)
			return err == nil && r != nil && r.Origin == rec.Origin && r.Seq == rec.Seq
		})
		return rec
	}

	read("handover", a, b, "old", false)

	a.put(t, "shop", "http://127.0.0.1:9002")
	set := read("set", a, b, "shop", false)
	b.h.WaitFor("web-2 holds the route", func() bool { return strings.Contains(b.held(), "shop>http://127.0.0.1:9002") })
	b.put(t, "shop", "https://[fd00::12]:8443")
	if change := read("change", b, a, "shop", false); change.HLC <= set.HLC {
		t.Errorf("the change has the clock %d, not later than the set at %d", change.HLC, set.HLC)
	}

	// The largest route the bounds allow: every list full, every text at
	// its bound.
	yes, no := true, false
	largest := routes.Route{ID: strings.Repeat("z", routes.MaxIDLen), Schild: &yes, TLS: routes.TLSOnDemand, UpstreamTLSInsecure: true, PreserveHost: &no, ForwardRealIP: &no,
		HealthURI: "/" + strings.Repeat("<", routes.MaxHealthURILen-1)}
	label := strings.Repeat("a", 61)
	for i := 0; i < routes.MaxHosts; i++ {
		largest.Hosts = append(largest.Hosts, strings.Join([]string{fmt.Sprintf("h%02d", i) + label[3:], label, label, label}, ".")+":65535")
	}
	for i := 0; i < routes.MaxUpstreams; i++ {
		largest.Upstreams = append(largest.Upstreams, "https://"+strings.Repeat("u", routes.MaxUpstreamLen-len("https://")))
	}
	if n := len(largest.Hosts[0]); n != routes.MaxHostLen {
		t.Fatalf("the test host has %d bytes, want %d", n, routes.MaxHostLen)
	}
	if err := a.h.Gateway.PutRoute(context.Background(), largest); err != nil {
		t.Fatalf("the largest route: %v", err)
	}
	read("largest route", a, b, largest.ID, false)

	a.h.WaitFor("web-1 holds the change of web-2", func() bool { return strings.Contains(a.held(), "shop>https://[fd00::12]:8443") })
	a.del(t, "shop")
	read("removal", a, b, "shop", true)
	b.h.WaitFor("web-2 holds the route web-1 handed over", func() bool { return strings.Contains(b.held(), "old>") })
	b.del(t, "old")
	read("removal of a route that was handed over", b, a, "old", true)
	a.del(t, largest.ID)
	read("removal of the largest route", a, b, largest.ID, true)
	routesOn(t, gws, "after every route was removed")
}
