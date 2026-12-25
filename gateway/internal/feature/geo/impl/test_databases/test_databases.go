// Package test_databases builds databases shaped like IPinfo Lite and MaxMind GeoLite2,
// TEST ONLY. The networks include real public resolver addresses because the download
// sanity check looks those up; the data itself is made up.
package test_databases

import (
	"bytes"
	"net"
	"strconv"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"
)

const BuiltAt = 1792800000 // 2026-10-24T00:00:00Z

type network struct {
	CIDR, Country, ASOrg, Domain string
	ASN                          uint32
	NetClass                     string // guessed from ASOrg
}

var Networks = []network{
	{"8.8.8.0/24", "US", "Example Search LLC", "search.example", 64510, "unknown"},
	{"1.1.1.0/24", "AU", "Example Edge Inc", "edge.example", 64511, "unknown"},
	{"9.9.9.0/24", "CH", "Example Resolver", "resolver.example", 64512, "unknown"},
	{"2001:4860::/32", "US", "Example Search LLC", "search.example", 64510, "unknown"},
	{"203.0.113.0/24", "NL", "Example Hosting B.V.", "hosting.example", 64500, "hosting"},
	{"198.51.100.0/24", "DE", "Example Telekom", "telekom.example", 64496, "residential"},
}

func NewWriter(t testing.TB, dbType string, build int) *mmdbwriter.Tree {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: dbType, Description: map[string]string{"en": dbType + " (TEST ONLY)"},
		IncludeReservedNetworks: true, IPVersion: 6, RecordSize: 28, BuildEpoch: int64(build)})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func Insert(t testing.TB, w *mmdbwriter.Tree, cidr string, rec mmdbtype.Map) {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Insert(n, rec); err != nil {
		t.Fatal(err)
	}
}

func BytesOf(t testing.TB, w *mmdbwriter.Tree) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := w.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// IPInfoLite builds an IPinfo-Lite-shaped database; extra adds fields to
// every record (paid tiers).
func IPInfoLite(t testing.TB, build int, extra mmdbtype.Map) []byte {
	w := NewWriter(t, "ipinfo ipinfo_lite.mmdb", build)
	for _, n := range Networks {
		rec := mmdbtype.Map{
			"country_code": mmdbtype.String(n.Country), "country": mmdbtype.String("Example Country"),
			"continent_code": mmdbtype.String("EU"), "continent": mmdbtype.String("Europe"),
			"asn": mmdbtype.String("AS" + strconv.Itoa(int(n.ASN))), "as_name": mmdbtype.String(n.ASOrg), "as_domain": mmdbtype.String(n.Domain),
		}
		for k, v := range extra {
			rec[k] = v
		}
		Insert(t, w, n.CIDR, rec)
	}
	return BytesOf(t, w)
}

func GeoLite2Country(t testing.TB, build int) []byte {
	w := NewWriter(t, "GeoLite2-Country", build)
	for _, n := range Networks {
		c := mmdbtype.Map{"iso_code": mmdbtype.String(n.Country), "names": mmdbtype.Map{"en": mmdbtype.String("Example")}}
		Insert(t, w, n.CIDR, mmdbtype.Map{"country": c, "registered_country": c, "continent": mmdbtype.Map{"code": mmdbtype.String("EU")}})
	}
	return BytesOf(t, w)
}

func GeoLite2ASN(t testing.TB, build int) []byte {
	w := NewWriter(t, "GeoLite2-ASN", build)
	for _, n := range Networks {
		Insert(t, w, n.CIDR, mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n.ASN), "autonomous_system_organization": mmdbtype.String(n.ASOrg)})
	}
	return BytesOf(t, w)
}

func AnonymousIP(t testing.TB, build int) []byte {
	w := NewWriter(t, "GeoIP2-Anonymous-IP", build)
	Insert(t, w, "203.0.113.0/24", mmdbtype.Map{"is_anonymous": mmdbtype.Bool(true), "is_anonymous_vpn": mmdbtype.Bool(true), "is_hosting_provider": mmdbtype.Bool(true)})
	Insert(t, w, "8.8.8.0/24", mmdbtype.Map{"is_hosting_provider": mmdbtype.Bool(true)})
	return BytesOf(t, w)
}

func OpenReader(t testing.TB, b []byte) *maxminddb.Reader {
	t.Helper()
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
