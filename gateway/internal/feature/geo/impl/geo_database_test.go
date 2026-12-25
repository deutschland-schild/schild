package impl

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl/test_databases"
)

func TestFixtureLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "geo.mmdb")
	if err := WriteFixture(p); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGeoDatabase(p)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]geo.GeoInfo{
		"203.0.113.42": {Country: "NL", City: "Amsterdam", ASN: 64500, ASOrg: "Example Hosting B.V.", NetClass: netclass.Hosting},
		"198.51.100.7": {Country: "DE", City: "Berlin", ASN: 64496, ASOrg: "Example Telekom", NetClass: netclass.Residential},
		"2001:db8::17": {Country: "NL", City: "Amsterdam", ASN: 64500, ASOrg: "Example Hosting B.V.", NetClass: netclass.Hosting},
		"8.8.8.8":      geo.UnknownGeo,
		"100.64.1.1":   {Country: "ZZ", City: "", ASN: 0, ASOrg: "", NetClass: netclass.CGNAT},
	}
	for ip, want := range cases {
		if got := db.Lookup(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %+v want %+v", ip, got, want)
		}
	}
	if src := db.DatabaseSource(); !src.Loaded || src.Source == "" || src.BuiltAt.Year() != 2026 {
		t.Fatalf("source %+v", src)
	}
}

func TestMissingDB(t *testing.T) {
	db, err := OpenGeoDatabase(filepath.Join(t.TempDir(), "nope.mmdb"))
	if err == nil {
		t.Skip("image geo db present on this machine")
	}
	if db.isLoaded() {
		t.Fatal("should not be loaded")
	}
	if got := db.Lookup(netip.MustParseAddr("203.0.113.1")); got.Country != "ZZ" {
		t.Fatal(got)
	}
}

// The benchmarks compare the bundled database with downloaded ones, which
// package database_record compares with geo.Map.
func benchDB(b *testing.B, provider string, files map[string][]byte, order []string) *GeoDatabase {
	dir := b.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name+".mmdb"), data, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	db, err := openDownloadedDatabases(provider, dir, order, filepath.Join(dir, "none.mmdb"))
	if err != nil {
		b.Fatal(err)
	}
	return db
}

var benchAddr = netip.MustParseAddr("198.51.100.7")

func BenchmarkLookupDBIP(b *testing.B) {
	p := filepath.Join(b.TempDir(), "geo.mmdb")
	if err := WriteFixture(p); err != nil {
		b.Fatal(err)
	}
	db, err := OpenGeoDatabase(p)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = db.Lookup(benchAddr)
	}
}

func BenchmarkLookupIPInfoLite(b *testing.B) {
	db := benchDB(b, cgeo.IPInfo, map[string][]byte{"ipinfo_lite": test_databases.IPInfoLite(b, test_databases.BuiltAt, nil)}, []string{"ipinfo_lite"})
	b.ReportAllocs()
	for b.Loop() {
		_ = db.Lookup(benchAddr)
	}
}

func BenchmarkLookupMaxMindGeoLite2(b *testing.B) {
	db := benchDB(b, cgeo.MaxMind, map[string][]byte{"GeoLite2-Country": test_databases.GeoLite2Country(b, test_databases.BuiltAt), "GeoLite2-ASN": test_databases.GeoLite2ASN(b, test_databases.BuiltAt)},
		[]string{"GeoLite2-Country", "GeoLite2-ASN"})
	b.ReportAllocs()
	for b.Loop() {
		_ = db.Lookup(benchAddr)
	}
}
