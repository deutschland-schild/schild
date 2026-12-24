package impl

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/for_preflight"
)

// databaseOnHost looks at the files of the lookup without a service, for `schild preflight`.
type databaseOnHost struct {
	settings config.GeoConfig
	getenv   func(string) string
}

func NewDatabaseOnHost(settings config.GeoConfig, getenv func(string) string) for_preflight.DatabaseOnHost {
	return databaseOnHost{settings: settings, getenv: getenv}
}

func (d databaseOnHost) DatabaseFile() (file string, ok bool) {
	return FindDatabaseFile(d.settings.DBPath)
}

func (d databaseOnHost) MissingNote() string { return missingDatabaseNote(d.settings) }

func (d databaseOnHost) DownloadDirectory() string { return downloadDirectory(d.settings) }

func (d databaseOnHost) TokenProblem() string {
	u := &databaseUpdater{provider: d.settings.Provider, tokenFile: d.settings.TokenFile, getenv: d.getenv}
	if _, failure := u.readToken(); failure != nil {
		return failure.detail
	}
	return ""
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
