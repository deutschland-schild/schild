package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	cgeo "github.com/deutschland-schild/schild/contract/geo"
)

func parse(t *testing.T, text string) (GeoConfig, error) {
	t.Helper()
	var g GeoConfig
	if err := json.Unmarshal([]byte(text), &g); err != nil {
		t.Fatal(err)
	}
	g.SetDefaults()
	return g, g.Check()
}

func TestDefaults(t *testing.T) {
	g, err := parse(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if g.DBPath != "/var/lib/schild/geo/geo.mmdb" || g.Provider != cgeo.DBIP || g.Downloads() || g.RefreshHours != 0 || g.Database != nil {
		t.Errorf("defaults %+v", g)
	}
	g, err = parse(t, `{"provider": "maxmind"}`)
	if err != nil || !g.Downloads() || g.RefreshHours != 24 || !slices.Equal(g.Database, []string{"GeoLite2-Country", "GeoLite2-ASN"}) {
		t.Errorf("maxmind: %v, %+v", err, g)
	}
	g, err = parse(t, `{"provider": "ipinfo"}`)
	if err != nil || !g.Downloads() || g.RefreshHours != 24 || !slices.Equal(g.Database, []string{"ipinfo_lite"}) {
		t.Errorf("ipinfo: %v, %+v", err, g)
	}
}

func TestValid(t *testing.T) {
	for _, text := range []string{
		`{"provider": "dbip", "db_path": "/var/lib/schild/geo/geo.mmdb"}`,
		`{"provider": "ipinfo", "token_file": "/etc/schild/ipinfo.token"}`,
		`{"provider": "ipinfo", "refresh_hours": 1}`,
		`{"provider": "ipinfo", "refresh_hours": 168}`,
		`{"provider": "maxmind", "token_file": "/etc/schild/maxmind.token", "database": ["GeoIP2-Country", "GeoIP2-ISP", "GeoIP2-Anonymous-IP"], "refresh_hours": 72}`,
		`{"provider": "maxmind", "database": ["a", "b", "c", "d"]}`,
	} {
		if _, err := parse(t, text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// The limits schild.schema.json had, and the key in the error.
func TestRefused(t *testing.T) {
	for _, c := range []struct{ name, text, key string }{
		{"unknown provider", `{"provider": "ip2location"}`, "geo.provider"},
		{"relative path", `{"db_path": "geo.mmdb"}`, "geo.db_path"},
		{"path with a space", `{"db_path": "/var/lib/my geo.mmdb"}`, "geo.db_path"},
		{"path too long", `{"db_path": "/` + strings.Repeat("a", 512) + `"}`, "geo.db_path"},
		{"relative token file", `{"provider": "ipinfo", "token_file": "ipinfo.token"}`, "geo.token_file"},
		{"token file for dbip", `{"provider": "dbip", "token_file": "/etc/schild/ipinfo.token"}`, "geo.token_file"},
		{"token file without a provider", `{"token_file": "/etc/schild/ipinfo.token"}`, "geo.token_file"},
		{"database for dbip", `{"provider": "dbip", "database": ["dbip-city-lite"]}`, "geo.database"},
		{"refresh for dbip", `{"refresh_hours": 24}`, "geo.refresh_hours"},
		{"refresh below 1", `{"provider": "maxmind", "refresh_hours": -1}`, "geo.refresh_hours"},
		{"refresh too long", `{"provider": "maxmind", "refresh_hours": 169}`, "geo.refresh_hours"},
		{"no database", `{"provider": "maxmind", "database": []}`, "geo.database"},
		{"five databases", `{"provider": "maxmind", "database": ["a", "b", "c", "d", "e"]}`, "geo.database"},
		{"database twice", `{"provider": "maxmind", "database": ["GeoLite2-ASN", "GeoLite2-ASN"]}`, "geo.database"},
		{"database is a path", `{"provider": "maxmind", "database": ["../GeoLite2-ASN"]}`, "geo.database"},
		{"database name too long", `{"provider": "maxmind", "database": ["` + strings.Repeat("a", 65) + `"]}`, "geo.database"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := parse(t, c.text)
			if contract.CodeOf(err) != contract.CodeConfig || !strings.Contains(err.Error(), c.key+":") {
				t.Errorf("%v, want an error of %s", err, c.key)
			}
		})
	}
}
