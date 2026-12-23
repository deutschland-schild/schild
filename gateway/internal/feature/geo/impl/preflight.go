package impl

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
)

// PreflightLines are the lines of this module in `schild preflight`: the database, in the
// words of the start log, and the provider it is downloaded from.
func PreflightLines(cfg config.GeoConfig, getenv func(string) string) []string {
	database := "note      " + missingDatabaseNote(cfg)
	if file, ok := FindDatabaseFile(cfg.DBPath); ok {
		database = "ok        geo database " + file
	}
	return append([]string{database}, downloadLines(cfg, getenv)...)
}

// downloadLines are the lines `schild preflight` prints for a provider that downloads.
// They name where the token comes from, never the token.
func downloadLines(cfg config.GeoConfig, getenv func(string) string) []string {
	if !cfg.Downloads() {
		return nil
	}
	out := []string{fmt.Sprintf("ok        geo provider %s: downloads %s every %d h into %s (outbound to the provider only, no visitor address)",
		cfg.Provider, strings.Join(cfg.Database, ", "), cfg.RefreshHours, downloadDirectory(cfg))}
	src := "$" + config.TokenEnv
	if cfg.TokenFile != "" {
		src = "token_file " + cfg.TokenFile
		if st, err := os.Stat(cfg.TokenFile); err == nil && st.Mode().Perm()&0o077 != 0 {
			out = append(out, fmt.Sprintf("WARN      geo token_file %s is readable by other users (mode %04o): chmod 600", cfg.TokenFile, st.Mode().Perm()))
		}
	}
	u := &databaseUpdater{provider: cfg.Provider, tokenFile: cfg.TokenFile, getenv: getenv}
	if _, failure := u.readToken(); failure != nil {
		out = append(out, fmt.Sprintf("WARN      geo token (%s): %s; the bundled DB-IP database stays in use", src, failure.detail))
	} else {
		out = append(out, fmt.Sprintf("ok        geo token from %s", src))
	}
	return out
}

// FindDatabaseFile returns the country database that is opened for path: the file itself or
// that of the container image.
func FindDatabaseFile(path string) (file string, ok bool) {
	countryPath, _ := bundledFiles(path)
	if st, err := os.Stat(countryPath); err == nil && st.Mode().IsRegular() {
		return countryPath, true
	}
	return "", false
}

// missingDatabaseNote is the one text for an installation without a database, in the log
// and in `schild preflight`. That is no error: the tarball ships none.
func missingDatabaseNote(cfg config.GeoConfig) string {
	return fmt.Sprintf("no geo database at %s or %s: country and network of an address stay unknown (ZZ), country rules match nothing; "+
		"the WAF, blocks, events and the dashboard work as usual. The container image ships one; "+
		"for other installations put a country database (.mmdb, e.g. DB-IP Lite) at geo.db_path or set geo.provider with your own token",
		cfg.DBPath, filepath.Join(imageDirectory, "country.mmdb"))
}
