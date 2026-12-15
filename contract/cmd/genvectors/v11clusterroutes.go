//go:build !release

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/contract/vectors"
)

// Class routes (cluster.md sections 4a and 5, routes; review of 2026-12-14): what a
// record of a declarative route is, what its removal is, and which of two
// records of one route is the state. Appended to the cluster-record
// vectors; the expected results are written out, not computed.
func genClusterRoutes(g *gen) {
	const c = "cluster-record"
	ctx := vectors.Context{}
	t0 := Now.Add(-time.Hour)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	h := func(d time.Duration) uint64 { return cluster.HLCOf(at(d)) }
	a, b, x := clusterKey("web-1"), clusterKey("web-2"), clusterKey("stranger")
	gk, err := cluster.GroupKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		panic(err)
	}
	group := cluster.GroupID(clusterPub(gk))
	self := func(k ed25519.PrivateKey, name, address string, hlc uint64) *cluster.Record {
		mm := cluster.Member{Name: name, Role: cluster.RoleGateway, PublicKey: base64.StdEncoding.EncodeToString(clusterPub(k)), Address: address, Joined: cluster.TimeText(t0)}
		mm.AdmitWith(gk, clusterPub(k))
		r := &cluster.Record{V: cluster.Version, Group: group, Class: cluster.ClassMembers, ID: clusterID(k), Origin: clusterID(k), Seq: 1, HLC: hlc}
		if err := r.Sign(k, mm); err != nil {
			panic(err)
		}
		return r
	}
	roster := []*cluster.Record{self(a, "web-1", "10.0.0.1:8790", h(0)), self(b, "web-2", "10.0.0.2:8790", h(time.Second))}

	blank := func(signer ed25519.PrivateKey, class, id string, seq, hlc uint64, deleted bool, expires string) *cluster.Record {
		return &cluster.Record{V: cluster.Version, Group: group, Class: class, ID: id, Origin: clusterID(signer), Seq: seq, HLC: hlc, Deleted: deleted, Expires: expires}
	}
	rec := func(signer ed25519.PrivateKey, class, id string, seq, hlc uint64, deleted bool, expires string, data any) *cluster.Record {
		r := blank(signer, class, id, seq, hlc, deleted, expires)
		if err := r.Sign(signer, data); err != nil {
			panic(err)
		}
		return r
	}
	// raw signs data that is bytes already, as they are.
	raw := func(signer ed25519.PrivateKey, id string, seq, hlc uint64, deleted bool, expires string, data string) *cluster.Record {
		r := blank(signer, cluster.ClassRoutes, id, seq, hlc, deleted, expires)
		if err := r.SignRaw(signer, []byte(data)); err != nil {
			panic(err)
		}
		return r
	}
	in := func(r, held *cluster.Record) m {
		x := m{"group": group, "members": roster, "record": r}
		if held != nil {
			x["held"] = held
		}
		return x
	}
	yes, no := true, false
	taken := func(name, desc string, r, held *cluster.Record, replaces *bool) {
		input := in(r, held)
		g.addResult(c, name, true, "", desc, ctx, mustJSON(input), input, cluster.VectorResult{Taken: true, Replaces: replaces})
	}
	refused := func(reason, name, desc string, r *cluster.Record) {
		input := in(r, nil)
		g.addResult(c, name, true, "", desc, ctx, mustJSON(input), input, cluster.VectorResult{Reason: reason})
	}
	no8 := func(name, desc string, r *cluster.Record) { refused("schema", name, desc, r) }

	const id = "shop"
	shop := func() routes.Route {
		return routes.Route{ID: id, Hosts: []string{"shop.example", "www.shop.example"}, Upstreams: []string{"http://10.0.0.5:8080"}}
	}
	// set is a route as a gateway writes it: no expires.
	set := func(signer ed25519.PrivateKey, seq, hlc uint64, rt routes.Route) *cluster.Record {
		return rec(signer, cluster.ClassRoutes, rt.ID, seq, hlc, false, "", rt)
	}
	keep := 30 * 24 * time.Hour
	// gone is a removal with its end d after the wall part of its clock.
	gone := func(signer ed25519.PrivateKey, seq uint64, when, d time.Duration) *cluster.Record {
		return rec(signer, cluster.ClassRoutes, id, seq, h(when), true, cluster.TimeText(at(when).Add(d)), nil)
	}

	// ---- taken
	taken("route", "A route as a gateway writes it: the id of the record is the id of the route, and the record has no expires.", set(b, 2, h(50*time.Minute), shop()), nil, nil)
	f := false
	full := routes.Route{ID: "api.internal_v2-a", Hosts: []string{"*.api.example", "api.example:8443"}, Upstreams: []string{"https://backend-1.internal:8443", "https://[fd00::12]:8443", "HTTP://app_server"},
		Schild: &f, TLS: routes.TLSOnDemand, UpstreamTLSInsecure: true, PreserveHost: &f, ForwardRealIP: &f, HealthURI: "/healthz?deep=1"}
	taken("route-every-field", "Every field of a route. An upstream is a scheme in any case, a name or an IPv6 address in brackets, and an optional port.", set(b, 2, h(50*time.Minute), full), nil, nil)
	taken("route-fields-null", "A field that is null reads as absent.",
		raw(b, id, 2, h(50*time.Minute), false, "", `{"id":"shop","hosts":["shop.example"],"upstreams":["http://10.0.0.5:8080"],"schild":null,"tls":null,"health_uri":null}`), nil, nil)
	taken("route-removed", "A removal as a gateway writes it: a tombstone without data, with expires 30 days after the wall part of its own clock.", gone(b, 3, 51*time.Minute, keep), nil, nil)
	ahead := rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute+60*time.Second), true, cluster.TimeText(at(51*time.Minute).Add(keep)), nil)
	taken("route-removed-clock-ahead-of-wall", "A removal as a gateway of 0.1.0-alpha.9 to 0.1.0-alpha.15 writes it, with expires 30 days after its wall clock. Its hybrid clock was 60 s ahead of that, so expires lies 60 s less than 30 days after the clock of the record.", ahead, nil, nil)
	taken("route-removed-expires-29-days", "The earliest expires: 29 days after the wall part of the record's clock.", gone(b, 3, 51*time.Minute, keep-24*time.Hour), nil, nil)
	taken("route-removed-expires-31-days", "The latest expires: 31 days after the wall part of the record's clock.", gone(b, 3, 51*time.Minute, keep+24*time.Hour), nil, nil)

	// ---- which record is the state (section 3)
	other := shop()
	other.Upstreams = []string{"http://10.0.0.6:8080"}
	early, late := set(a, 7, h(50*time.Minute), shop()), set(b, 2, h(52*time.Minute), other)
	taken("route-replaces-later-clock", "Two records of one route: the later clock is the state.", late, early, &yes)
	taken("route-replaces-not-earlier-clock", "The earlier clock is not, whatever order the two arrive in.", early, late, &no)
	taken("route-removal-replaces-earlier-set", "A removal after a set: the route is gone.", gone(b, 3, 53*time.Minute, keep), early, &yes)
	taken("route-removal-not-against-later-set", "A removal against a later set is taken and does not become the state: the route stays.", gone(a, 8, 51*time.Minute, keep), late, &no)
	taken("route-set-replaces-earlier-removal", "A route set again after its removal is back.", late, gone(a, 8, 51*time.Minute, keep), &yes)
	sameSet, sameGone := set(a, 7, h(52*time.Minute), shop()), gone(b, 3, 52*time.Minute, keep)
	taken("route-removal-replaces-set-same-clock", "At the same clock the removal beats the set.", sameGone, sameSet, &yes)
	taken("route-set-not-against-removal-same-clock", "And the set does not beat the removal.", sameSet, sameGone, &no)

	// ---- an unknown class next to it
	refused("class", "route-class-unknown-next-to-it", "A class named like it that this version does not have: kept unread, not read as a route.",
		rec(b, "routes_v2", id, 2, h(50*time.Minute), false, "", shop()))

	// ---- check 3: the id, before anything else of the class
	badID := func(rid string) routes.Route { rt := shop(); rt.ID = rid; return rt }
	no8("route-id-upper-case", "A route id is lower case (check 3).", set(b, 2, h(50*time.Minute), badID("Shop")))
	no8("route-id-65-characters", "A route id has at most 64 characters (check 3).", set(b, 2, h(50*time.Minute), badID("s"+strings.Repeat("h", 64))))
	no8("route-id-starts-with-dot", "A route id starts with a letter or a digit (check 3).", set(b, 2, h(50*time.Minute), badID(".shop")))
	no8("route-removed-id-malformed", "The id of a removal is a route id too (check 3).", rec(b, cluster.ClassRoutes, "!", 3, h(51*time.Minute), true, cluster.TimeText(at(51*time.Minute).Add(keep)), nil))
	no8("route-id-malformed-of-stranger", "The id is checked before the origin: a record of no member with a malformed id is refused for good (check 3), not asked for again.",
		rec(x, cluster.ClassRoutes, "!", 1, h(51*time.Minute), true, cluster.TimeText(at(51*time.Minute).Add(keep)), nil))
	refused("origin", "route-of-stranger", "A well-formed route of a key that is no member (check 5).", set(x, 1, h(50*time.Minute), shop()))

	// ---- check 3b: expires is a time
	no8("route-removed-expires-no-time", "expires is a time (check 3b).", rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute), true, "in 30 days", nil))

	// ---- check 7 comes before the rules of the class
	bent := gone(b, 3, 51*time.Minute, time.Hour)
	bent.Seq = 4
	refused("signature", "route-removed-early-expires-bad-signature", "The bounds of expires are rules of the class (check 8): a record whose signature does not verify is refused for that (check 7).", bent)

	// ---- check 8: the removal
	no8("route-removed-without-expires", "A removal names when it is dropped.", rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute), true, "", nil))
	no8("route-removed-expires-one-hour", "An early expires would drop the only evidence of the removal.", gone(b, 3, 51*time.Minute, time.Hour))
	no8("route-removed-expires-in-the-past", "expires before the record's own clock.", gone(b, 3, 51*time.Minute, -24*time.Hour))
	no8("route-removed-expires-under-29-days", "One second under the earliest expires.", gone(b, 3, 51*time.Minute, keep-24*time.Hour-time.Second))
	no8("route-removed-expires-over-31-days", "One second over the latest expires.", gone(b, 3, 51*time.Minute, keep+24*time.Hour+time.Second))
	no8("route-removed-expires-year-2099", "A removal does not stay for good.", rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute), true, "2099-01-01T00:00:00Z", nil))
	whole := cluster.TimeText(at(51 * time.Minute).Add(keep))
	no8("route-removed-expires-fraction", "expires of a removal is in whole seconds.", rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute), true, strings.TrimSuffix(whole, "Z")+".5Z", nil))
	no8("route-removed-with-route", "A removal has no data: not the route it removes.", rec(b, cluster.ClassRoutes, id, 3, h(51*time.Minute), true, whole, shop()))
	no8("route-removed-with-null", "No data is no bytes, not the JSON null.", raw(b, id, 3, h(51*time.Minute), true, whole, "null"))
	no8("route-removed-with-empty-object", "And not an empty object.", raw(b, id, 3, h(51*time.Minute), true, whole, "{}"))

	// ---- check 8: the route
	no8("route-with-expires", "A route has no expires: it stays until it is removed.", rec(b, cluster.ClassRoutes, id, 2, h(50*time.Minute), false, whole, shop()))
	no8("route-without-data", "A record that is no removal has data.", rec(b, cluster.ClassRoutes, id, 2, h(50*time.Minute), false, "", nil))
	no8("route-null", "The JSON null is no route.", raw(b, id, 2, h(50*time.Minute), false, "", "null"))
	no8("route-list", "The data is one JSON object.", raw(b, id, 2, h(50*time.Minute), false, "", `[{"id":"shop","hosts":["shop.example"],"upstreams":["http://10.0.0.5:8080"]}]`))
	no8("route-id-not-of-record", "The id in the data is the id of the record.", rec(b, cluster.ClassRoutes, id, 2, h(50*time.Minute), false, "", badID("blog")))
	no8("route-unknown-field", "Data with a field the class does not have.",
		raw(b, id, 2, h(50*time.Minute), false, "", `{"id":"shop","hosts":["shop.example"],"upstreams":["http://10.0.0.5:8080"],"weight":1}`))
	no8("route-hosts-text", "hosts is a list.", raw(b, id, 2, h(50*time.Minute), false, "", `{"id":"shop","hosts":"shop.example","upstreams":["http://10.0.0.5:8080"]}`))
	no8("route-schild-text", "schild is true or false.", raw(b, id, 2, h(50*time.Minute), false, "", `{"id":"shop","hosts":["shop.example"],"upstreams":["http://10.0.0.5:8080"],"schild":"no"}`))
	with := func(change func(*routes.Route)) *cluster.Record {
		rt := shop()
		change(&rt)
		return set(b, 2, h(50*time.Minute), rt)
	}
	names := func(n int, format string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(format, i)
		}
		return out
	}
	no8("route-no-hosts", "A route has at least one host.", with(func(r *routes.Route) { r.Hosts = []string{} }))
	no8("route-65-hosts", "A route has at most 64 hosts.", with(func(r *routes.Route) { r.Hosts = names(65, "h%d.example") }))
	no8("route-host-twice", "No host twice.", with(func(r *routes.Route) { r.Hosts = []string{"shop.example", "shop.example"} }))
	no8("route-host-upper-case", "A host is lower case.", with(func(r *routes.Route) { r.Hosts = []string{"Shop.example"} }))
	no8("route-host-with-path", "A host is a name, not a URL.", with(func(r *routes.Route) { r.Hosts = []string{"shop.example/admin"} }))
	no8("route-host-254-bytes", "A host has at most 253 bytes.", with(func(r *routes.Route) { r.Hosts = []string{strings.Repeat("a.", 126) + "ab"} }))
	no8("route-no-upstreams", "A route has at least one upstream.", with(func(r *routes.Route) { r.Upstreams = nil }))
	no8("route-17-upstreams", "A route has at most 16 upstreams.", with(func(r *routes.Route) { r.Upstreams = names(17, "http://10.0.0.%d:8080") }))
	up := func(name, desc, u string) { no8(name, desc, with(func(r *routes.Route) { r.Upstreams = []string{u} })) }
	up("route-upstream-other-scheme", "An upstream is http or https.", "ftp://10.0.0.5")
	up("route-upstream-without-scheme", "An upstream names its scheme.", "10.0.0.5:8080")
	up("route-upstream-with-path", "An upstream has no path, not even a slash.", "http://10.0.0.5:8080/")
	up("route-upstream-with-user", "An upstream has no user.", "http://admin@10.0.0.5:8080")
	up("route-upstream-with-query", "An upstream has no query.", "http://10.0.0.5:8080?x=1")
	up("route-upstream-port-not-a-number", "A port is 1 to 5 digits.", "http://10.0.0.5:http")
	up("route-upstream-ipv6-without-brackets", "An IPv6 address stands in brackets.", "http://fd00::12:8080")
	up("route-upstream-brackets-without-address", "What stands in brackets is an IPv6 address.", "http://[1.2]:8080")
	up("route-upstream-ipv6-with-zone", "An IPv6 address has no zone.", "http://[fe80::1%25eth0]:8080")
	up("route-upstream-name-with-other-characters", "A name has letters, digits, the dot, the hyphen and the underscore.", "http://shop~1.internal")
	up("route-upstream-empty-port", "A colon is followed by a port.", "http://10.0.0.5:")
	up("route-upstream-block", "An upstream holds no space and no brace: it is written into a Caddyfile.", "http://10.0.0.5:8080 {\n}")
	// An upstream has at most 256 bytes as a whole (routes.MaxUpstreamLen,
	// the bound of the API schema). Both addresses fit the form: only the
	// length tells them apart.
	longest := "http://" + strings.Repeat("u", routes.MaxUpstreamLen-len("http://"))
	taken("route-upstream-256-bytes", "An upstream of 256 bytes, scheme and port included: the longest one.", with(func(r *routes.Route) { r.Upstreams = []string{longest} }), nil, nil)
	up("route-upstream-257-bytes", "An upstream has at most 256 bytes. This one keeps the form and is one byte longer.", longest+"u")
	no8("route-tls-unknown", "tls is auto, on_demand or off.", with(func(r *routes.Route) { r.TLS = "internal" }))
	no8("route-health-uri-relative", "health_uri starts with a slash.", with(func(r *routes.Route) { r.HealthURI = "healthz" }))
	no8("route-health-uri-257-bytes", "health_uri has at most 256 bytes.", with(func(r *routes.Route) { r.HealthURI = "/" + strings.Repeat("a", 256) }))
	no8("route-health-uri-with-space", "health_uri holds no space.", with(func(r *routes.Route) { r.HealthURI = "/health check" }))

	// ---- the size of the data. A route has at most 32 KiB of data, measured
	// on the decoded data of the record as it is (check 8). The bound of
	// every record, 256 KiB, comes before the signature (check 6a).
	compact := mustJSON(shop())
	pad := func(n int) string {
		return string(compact[:len(compact)-1]) + strings.Repeat(" ", n-len(compact)) + "}"
	}
	big := func(r *cluster.Record) m { return in(r, nil) }
	g.addResult(c, "route-data-32-kib", true, "", "A route whose data is 32 KiB (32768 bytes) of JSON, filled up with spaces: the bound of the class, measured on the decoded data as it is. (input_decoded is left out for its size.)",
		ctx, mustJSON(big(raw(b, id, 2, h(50*time.Minute), false, "", pad(routes.MaxEncodedLen)))), nil, cluster.VectorResult{Taken: true})
	g.addResult(c, "route-data-over-32-kib", true, "", "One byte more, signed by a member: refused by the class (check 8). (input_decoded is left out for its size.)",
		ctx, mustJSON(big(raw(b, id, 2, h(50*time.Minute), false, "", pad(routes.MaxEncodedLen+1)))), nil, cluster.VectorResult{Reason: "schema"})
	atLimit := raw(b, id, 2, h(50*time.Minute), false, "", pad(cluster.MaxData))
	sig := atLimit.Sig
	atLimit.Seq = 3
	g.addResult(c, "route-data-256-kib-bad-signature", true, "", "Data of 256 KiB, the bound of every record, with a signature that does not verify: the size passes check 6a, so the record is refused for its signature (check 7). With a signature that verifies the class would refuse it (check 8). (input_decoded is left out for its size.)",
		ctx, mustJSON(big(atLimit)), nil, cluster.VectorResult{Reason: "signature"})
	over := blank(b, cluster.ClassRoutes, id, 3, h(50*time.Minute), false, "")
	over.Data = base64.StdEncoding.EncodeToString([]byte(pad(cluster.MaxData + 1)))
	over.Sig = sig
	if bytes.Equal([]byte(over.Data), []byte(atLimit.Data)) {
		panic("oversized vector is not oversized")
	}
	g.addResult(c, "route-data-over-256-kib", true, "", "One byte more, with the same signature: refused for its size (check 6a) before the signature is looked at. (input_decoded is left out for its size.)",
		ctx, mustJSON(big(over)), nil, cluster.VectorResult{Reason: "schema"})

	// ---- the data is one JSON value, and a field has one name (section 5,
	// "The data of a record"; review of 2026-12-14, round 2, finding E). Go's
	// Decoder.More took what stands behind the object, and the two readers
	// folded the letters of a field name differently.
	const route = `{"id":"shop","hosts":["shop.example"],"upstreams":["http://10.0.0.5:8080"]}`
	at50 := func(data string) *cluster.Record { return raw(b, id, 2, h(50*time.Minute), false, "", data) }
	taken("route-data-white-space-around", "White space before and behind the object is no data.", at50(" \n"+route+"\r\n\t "), nil, nil)
	no8("route-data-then-closing-bracket", "Nothing stands behind the object: not a closing bracket.", at50(route+"]"))
	no8("route-data-then-closing-brace", "And not a closing brace.", at50(route+"}"))
	no8("route-data-then-second-object", "And not a second object.", at50(route+"{}"))
	no8("route-data-then-comma", "And not a comma.", at50(route+","))
	named := func(name string) *cluster.Record { return at50(strings.Replace(route, `"hosts"`, `"`+name+`"`, 1)) }
	no8("route-field-name-upper-case", "A field is named exactly as the class writes it: HOSTS is an unknown field.", named("HOSTS"))
	no8("route-field-name-first-letter-upper-case", "So is Hosts.", named("Hosts"))
	no8("route-field-name-ligature-st", "The ligature U+FB06 is not the letters s and t.", named("ho\ufb06s"))
	no8("route-field-name-long-s", "The long s U+017F is not the letter s.", named("ho\u017fts"))
	taken("route-field-name-escaped", "A name is compared after its JSON escapes are read: \\u0068osts is hosts.", named(`\u0068osts`), nil, nil)
}
