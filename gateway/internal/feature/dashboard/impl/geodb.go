package impl

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

// GeoDB describes the geo database (v0.5: provider and download state;
// the token is never part of it).
type GeoDB struct {
	Source         string   `json:"source,omitempty"`
	BuiltAt        string   `json:"built_at,omitempty"`
	Provider       string   `json:"provider,omitempty"`
	Databases      []string `json:"databases,omitempty"`
	OptionalFields []string `json:"optional_fields,omitempty"`
	// RefreshedAt only with a downloading provider; null until the first
	// successful download.
	RefreshedAt *NullTime `json:"refreshed_at,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt string    `json:"last_error_at,omitempty"`
}

// NullTime is an optional timestamp that is sent as null when empty.
type NullTime string

// MarshalJSON writes null for the empty value.
func (t NullTime) MarshalJSON() ([]byte, error) {
	if t == "" {
		return []byte("null"), nil
	}
	return json.Marshal(string(t))
}

// geoSource describes the geo database that runs; the zero value: none.
func (s *DashboardService) geoSource() geo.DatabaseSource {
	if g, ok := s.geo.(geo.HasDatabaseSource); ok {
		return g.SourceInfo()
	}
	return geo.DatabaseSource{}
}

// geoDB is Overview.geo_db: "Geo-Daten: <provider>, Stand <built_at>" and,
// with a downloading provider (FEAT-11), the refresh state. Nil when the
// bundled database is missing and nothing downloads.
func geoDB(s geo.DatabaseSource) *GeoDB {
	if !s.Loaded && !s.Downloads {
		return nil
	}
	g := &GeoDB{Provider: s.Provider}
	if s.Loaded {
		g.Source, g.BuiltAt = s.Source, ts(s.BuiltAt)
		g.Databases, g.OptionalFields = s.Databases, s.OptionalFields
	}
	if s.Downloads {
		var r NullTime
		if !s.RefreshedAt.IsZero() {
			r = NullTime(ts(s.RefreshedAt))
		}
		g.RefreshedAt = &r
		if s.LastError != "" {
			g.LastError, g.LastErrorAt = s.LastError, ts(s.LastErrorAt)
		}
	}
	return g
}
