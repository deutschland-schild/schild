package internal

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
)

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
		"for other installations put a country database (.mmdb, e.g. DB-IP Lite) at geo.database_file or set geo.provider with your own token",
		cfg.DatabaseFile, filepath.Join(imageDirectory, "country.mmdb"))
}
