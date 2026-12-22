package impl

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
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
	cases := map[string]modules.GeoInfo{
		"203.0.113.42": {Country: "NL", City: "Amsterdam", ASN: 64500, ASOrg: "Example Hosting B.V.", NetClass: "hosting"},
		"198.51.100.7": {Country: "DE", City: "Berlin", ASN: 64496, ASOrg: "Example Telekom", NetClass: "residential"},
		"2001:db8::17": {Country: "NL", City: "Amsterdam", ASN: 64500, ASOrg: "Example Hosting B.V.", NetClass: "hosting"},
		"8.8.8.8":      modules.UnknownGeo,
		"100.64.1.1":   {Country: "ZZ", City: "", ASN: 0, ASOrg: "", NetClass: "cgnat"},
	}
	for ip, want := range cases {
		if got := db.Lookup(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %+v want %+v", ip, got, want)
		}
	}
	if src := db.SourceInfo(); !src.Loaded || src.Source == "" || src.BuiltAt.Year() != 2026 {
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

func TestClassify(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.1")
	cases := map[string]string{"Hetzner Online GmbH": "hosting", "Deutsche Telekom AG": "residential", "Freie Universitaet Berlin": "education", "": "unknown", "Some Org": "unknown"}
	for org, want := range cases {
		if got := guessNetClass(a, org); got != want {
			t.Errorf("%s: %s want %s", org, got, want)
		}
	}
}
