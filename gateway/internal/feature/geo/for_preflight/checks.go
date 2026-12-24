package for_preflight

import (
	"fmt"
	"os"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/preflight"
)

// DatabaseOnHost is what the lookup finds on this host with its settings.
type DatabaseOnHost interface {
	// DatabaseFile is the country database that is used without a download.
	DatabaseFile() (file string, ok bool)
	// MissingNote is the text for an installation without one, as in the start log.
	MissingNote() string
	DownloadDirectory() string
	// TokenProblem says why the token of the provider cannot be used, "" for one that can.
	// It never names the token.
	TokenProblem() string
}

// Checks are the database and the provider it is downloaded from.
func Checks(databaseOnHost func(settings config.GeoConfig, getenv func(string) string) DatabaseOnHost) preflight.Checks {
	return preflight.Checks{Host: func(configPath string, getenv func(string) string) ([]string, error) {
		var settings config.GeoConfig
		if err := caddy_config.ModuleSettings(configPath, "geo", &settings); err != nil {
			return nil, err
		}
		settings.SetDefaults()
		if err := settings.Check(); err != nil {
			return nil, err
		}
		host := databaseOnHost(settings, getenv)
		return append([]string{databaseLine(host)}, downloadLines(settings, host)...), nil
	}}
}

func databaseLine(host DatabaseOnHost) string {
	if file, ok := host.DatabaseFile(); ok {
		return "ok        geo database " + file
	}
	return "note      " + host.MissingNote()
}

// downloadLines are those of a provider that downloads. They name where the token comes from,
// never the token.
func downloadLines(settings config.GeoConfig, host DatabaseOnHost) []string {
	if !settings.Downloads() {
		return nil
	}
	out := []string{fmt.Sprintf("ok        geo provider %s: downloads %s every %d h into %s (outbound to the provider only, no visitor address)",
		settings.Provider, strings.Join(settings.Database, ", "), settings.RefreshHours, host.DownloadDirectory())}
	src := "$" + config.TokenEnv
	if settings.TokenFile != "" {
		src = "token_file " + settings.TokenFile
		if st, err := os.Stat(settings.TokenFile); err == nil && st.Mode().Perm()&0o077 != 0 {
			out = append(out, fmt.Sprintf("WARN      geo token_file %s is readable by other users (mode %04o): chmod 600", settings.TokenFile, st.Mode().Perm()))
		}
	}
	if problem := host.TokenProblem(); problem != "" {
		return append(out, fmt.Sprintf("WARN      geo token (%s): %s; the bundled DB-IP database stays in use", src, problem))
	}
	return append(out, fmt.Sprintf("ok        geo token from %s", src))
}
