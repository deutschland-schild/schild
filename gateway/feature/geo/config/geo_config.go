// Package config is what an operator can set for the geo lookup: the JSON of the Caddy
// module schild.geo, its defaults and its checks. It imports nothing of the lookup, so the
// module and the service can both use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// GeoConfig says which database tells where an address comes from. Every lookup is local
// (MVP-22, D35). With the provider ipinfo or maxmind the gateway downloads the database
// with the operator's own token, and that is the only connection it opens for this. In the Caddyfile it is the
// block geo of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.geo
//
// A change needs a reload.
type GeoConfig struct {
	// DatabaseFile is the database that is used without a download. Downloaded ones lie in a
	// directory next to it.
	DatabaseFile string `json:"database_file"`
	Provider     string `json:"provider,omitempty"` // dbip, ipinfo or maxmind
	// TokenFile holds the token in one line, for maxmind "<account id>:<licence key>".
	// Without it the token comes from TokenEnv. The token itself is no setting.
	TokenFile string `json:"token_file,omitempty"`
	// Databases are the names of the databases to download. The first that has a field wins.
	Databases []string `json:"databases,omitempty"`
	// AutoUpdateInterval is how often the gateway looks for a newer one.
	AutoUpdateInterval caddy.Duration `json:"auto_update_interval,omitempty"`
}

// TokenEnv is the environment variable with the token when TokenFile is not set.
const TokenEnv = "SCHILD_GEO_TOKEN"

const (
	defaultDatabaseFile       = "/var/lib/schild/geo/geo.mmdb"
	defaultAutoUpdateInterval = caddy.Duration(duration_settings.Day)
)

var defaultDatabases = map[string][]string{
	cgeo.IPInfo:  {"ipinfo_lite"},
	cgeo.MaxMind: {"GeoLite2-Country", "GeoLite2-ASN"},
}

// Downloads reports whether the provider is one whose database the gateway downloads.
func (g *GeoConfig) Downloads() bool {
	return g.Provider == cgeo.IPInfo || g.Provider == cgeo.MaxMind
}

// SetDefaults fills in what is not set.
func (g *GeoConfig) SetDefaults() {
	if g.DatabaseFile == "" {
		g.DatabaseFile = defaultDatabaseFile
	}
	if g.Provider == "" {
		g.Provider = cgeo.DBIP
	}
	if !g.Downloads() {
		return
	}
	if g.AutoUpdateInterval == 0 {
		g.AutoUpdateInterval = defaultAutoUpdateInterval
	}
	if g.Databases == nil { // an empty list is refused, not replaced
		g.Databases = slices.Clone(defaultDatabases[g.Provider])
	}
}

// Check refuses settings that no lookup can run with. Call it after SetDefaults.
func (g *GeoConfig) Check() error {
	if !slices.Contains(cgeo.Providers, g.Provider) {
		return invalid("provider", "%q is not dbip, ipinfo or maxmind", g.Provider)
	}
	if !absolutePath.MatchString(g.DatabaseFile) {
		return invalid("database_file", "%q is not an absolute path of letters, digits and ._/-", g.DatabaseFile)
	}
	if !g.Downloads() {
		return g.checkNothingToDownload()
	}
	if g.TokenFile != "" && !absolutePath.MatchString(g.TokenFile) {
		return invalid("token_file", "%q is not an absolute path of letters, digits and ._/-", g.TokenFile)
	}
	if err := duration_settings.Check(g.AutoUpdateInterval, time.Minute, time.Hour, 7*duration_settings.Day); err != nil {
		return invalid("auto_update_interval", "%v", err)
	}
	if len(g.Databases) < 1 || len(g.Databases) > 4 {
		return invalid("databases", "%d names, and it takes 1 to 4", len(g.Databases))
	}
	for i, name := range g.Databases {
		// The name becomes a part of a path and of a URL.
		if !databaseName.MatchString(name) || slices.Contains(g.Databases[:i], name) {
			return invalid("databases", "%q is no name of a database or twice in the list", name)
		}
	}
	return nil
}

// checkNothingToDownload refuses the settings of a download for the bundled database: who
// sets them expects one.
func (g *GeoConfig) checkNothingToDownload() error {
	for _, s := range []struct {
		key string
		set bool
	}{
		{"token_file", g.TokenFile != ""},
		{"databases", g.Databases != nil},
		{"auto_update_interval", g.AutoUpdateInterval != 0},
	} {
		if s.set {
			return invalid(s.key, "only with the provider ipinfo or maxmind, and it is %s", g.Provider)
		}
	}
	return nil
}

var (
	absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
	databaseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "geo."+key+": "+format, args...)
}
