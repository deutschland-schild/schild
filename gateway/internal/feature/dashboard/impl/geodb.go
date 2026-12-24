package impl

import (
	"encoding/json"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
)

// overviewGeoDB describes the geo database (v0.5: provider and download state;
// the token is never part of it).
type overviewGeoDB struct {
	Source         string   `json:"source,omitempty"`
	BuiltAt        string   `json:"built_at,omitempty"`
	Provider       string   `json:"provider,omitempty"`
	Databases      []string `json:"databases,omitempty"`
	OptionalFields []string `json:"optional_fields,omitempty"`
	// RefreshedAt only with a downloading provider; null until the first
	// successful download.
	RefreshedAt *nullableTime `json:"refreshed_at,omitempty"`
	LastError   string        `json:"last_error,omitempty"`
	LastErrorAt string        `json:"last_error_at,omitempty"`
}

// nullableTime is sent as null when it is empty.
type nullableTime string

func (t nullableTime) MarshalJSON() ([]byte, error) {
	if t == "" {
		return []byte("null"), nil
	}
	return json.Marshal(string(t))
}

// geoSource describes the geo database that runs; the zero value: none.
func (s *DashboardService) geoSource() geo.DatabaseSource {
	if g, ok := s.geo.(geo.ProvidesDatabaseSource); ok {
		return g.DatabaseSource()
	}
	return geo.DatabaseSource{}
}

// newOverviewGeoDB is Overview.geo_db: "Geo-Daten: <provider>, Stand <built_at>" and,
// with a downloading provider (FEAT-11), the refresh state. Nil when the
// bundled database is missing and nothing downloads.
func newOverviewGeoDB(s geo.DatabaseSource) *overviewGeoDB {
	if !s.Loaded && !s.Downloads {
		return nil
	}
	g := &overviewGeoDB{Provider: s.Provider}
	if s.Loaded {
		g.Source, g.BuiltAt = s.Source, timeText(s.BuiltAt)
		g.Databases, g.OptionalFields = s.Databases, s.OptionalFields
	}
	if s.Downloads {
		var r nullableTime
		if !s.RefreshedAt.IsZero() {
			r = nullableTime(timeText(s.RefreshedAt))
		}
		g.RefreshedAt = &r
		if s.LastError != "" {
			g.LastError, g.LastErrorAt = s.LastError, timeText(s.LastErrorAt)
		}
	}
	return g
}
