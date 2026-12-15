package routes_test

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
)

// The bounds of the API schema (contracts/api/client-dashboard.openapi.yaml,
// schema Route) hold in Validate: a route that passes was never too large
// for the schema.
func TestValidateKeepsTheBoundsOfTheAPISchema(t *testing.T) {
	ok := routes.Route{ID: "shop", Hosts: []string{"shop.example"}, Upstreams: []string{"http://127.0.0.1:9001"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	long := func(n int) string { return "http://" + strings.Repeat("x", n-len("http://")) }
	at := ok
	at.Upstreams = []string{long(routes.MaxUpstreamLen)}
	if err := at.Validate(); err != nil {
		t.Errorf("an upstream of %d bytes: %v", routes.MaxUpstreamLen, err)
	}
	over := ok
	over.Upstreams = []string{long(routes.MaxUpstreamLen + 1)}
	if err := over.Validate(); err == nil {
		t.Errorf("an upstream of %d bytes passed", routes.MaxUpstreamLen+1)
	}
	// What the review loaded into Caddy: an upstream of 256 KiB.
	over.Upstreams = []string{long(262151)}
	if err := over.Validate(); err == nil {
		t.Error("an upstream of 256 KiB passed")
	}
}

// The largest route the bounds allow fits the record of a group: a route
// that passes Validate can always be written.
func TestLargestRouteFitsARecord(t *testing.T) {
	no := false
	r := routes.Route{ID: strings.Repeat("a", routes.MaxIDLen), Schild: &no, TLS: routes.TLSOnDemand, UpstreamTLSInsecure: true, PreserveHost: &no, ForwardRealIP: &no,
		HealthURI: "/" + strings.Repeat("h", routes.MaxHealthURILen-1)}
	for i := 0; i < routes.MaxHosts; i++ {
		// 253 bytes: four labels of 61, the first one different per host,
		// and a port.
		label := strings.Repeat("a", 61)
		first := string(rune('a'+i%26)) + string(rune('a'+i/26)) + label[2:]
		r.Hosts = append(r.Hosts, strings.Join([]string{first, label, label, label}, ".")+":65535")
	}
	if n := len(r.Hosts[0]); n != routes.MaxHostLen {
		t.Fatalf("the test host has %d bytes, want %d", n, routes.MaxHostLen)
	}
	for i := 0; i < routes.MaxUpstreams; i++ {
		r.Upstreams = append(r.Upstreams, "http://"+strings.Repeat("u", routes.MaxUpstreamLen-len("http://")))
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("the largest route does not pass: %v", err)
	}
	raw, _ := json.Marshal(r)
	if len(raw) > routes.MaxEncodedLen || routes.MaxEncodedLen > cluster.MaxData {
		t.Fatalf("the largest route has %d bytes; bound of a route %d, of the data of a record %d", len(raw), routes.MaxEncodedLen, cluster.MaxData)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	rec := &cluster.Record{V: cluster.Version, Group: "g", Class: cluster.ClassRoutes, ID: r.ID, Origin: "o", Seq: 1, HLC: 1}
	if err := rec.Sign(key, r); err != nil {
		t.Fatalf("the largest route does not fit a record: %v", err)
	}
	wire, _ := json.Marshal(rec)
	if len(wire) > cluster.MaxRecord {
		t.Fatalf("the record of the largest route has %d bytes, more than %d", len(wire), cluster.MaxRecord)
	}
}
