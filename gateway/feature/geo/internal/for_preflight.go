package internal

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/feature/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// databaseOnHost looks at the files of the lookup without a service, for `schild preflight`.
type databaseOnHost struct {
	settings config.GeoConfig
	getenv   func(string) string
}

// PreflightChecks are the database that is used and the provider it is downloaded from. No
// service exists before a start, so the factory asks for them.
func PreflightChecks() preflight.Checks {
	return preflight.Checks{Host: func(configPath string, getenv func(string) string) ([]string, error) {
		var settings config.GeoConfig
		if err := caddy_config.ModuleSettings(configPath, "geo", &settings); err != nil {
			return nil, err
		}
		settings.SetDefaults()
		if err := settings.Check(); err != nil {
			return nil, err
		}
		host := databaseOnHost{settings: settings, getenv: getenv}
		return append([]string{host.databaseLine()}, host.downloadLines()...), nil
	}}
}

func (d databaseOnHost) databaseLine() string {
	if file, ok := FindDatabaseFile(d.settings.DatabaseFile); ok {
		return "ok        geo database " + file
	}
	return "note      " + missingDatabaseNote(d.settings)
}

// downloadLines are those of a provider that downloads. They name where the token comes from,
// never the token.
func (d databaseOnHost) downloadLines() []string {
	settings := d.settings
	if !settings.Downloads() {
		return nil
	}
	out := []string{fmt.Sprintf("ok        geo provider %s: downloads %s every %s into %s (outbound to the provider only, no visitor address)",
		settings.Provider, strings.Join(settings.Databases, ", "), duration_settings.Text(time.Duration(settings.AutoUpdateInterval)), downloadDirectory(settings))}
	src := "$" + config.TokenEnv
	if settings.TokenFile != "" {
		src = "token_file " + settings.TokenFile
		if st, err := os.Stat(settings.TokenFile); err == nil && st.Mode().Perm()&0o077 != 0 {
			out = append(out, fmt.Sprintf("WARN      geo token_file %s is readable by other users (mode %04o): chmod 600", settings.TokenFile, st.Mode().Perm()))
		}
	}
	if problem := d.tokenProblem(); problem != "" {
		return append(out, fmt.Sprintf("WARN      geo token (%s): %s; the bundled DB-IP database stays in use", src, problem))
	}
	return append(out, fmt.Sprintf("ok        geo token from %s", src))
}

// tokenProblem says why the token of the provider cannot be used, "" for one that can. It
// never names the token.
func (d databaseOnHost) tokenProblem() string {
	u := &databaseUpdater{provider: d.settings.Provider, tokenFile: d.settings.TokenFile, getenv: d.getenv}
	if _, failure := u.readToken(); failure != nil {
		return failure.detail
	}
	return ""
}
