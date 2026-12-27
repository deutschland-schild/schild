package internal

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo/internal/database_record"
)

// imageDirectory is where the container image has its database. It lies outside the
// data volume: a volume mounted on /var/lib/schild would hide it.
const imageDirectory = "/usr/share/schild/geo"

// GeoDatabase finds what is known of an address. Its files are replaced while it is
// in use.
type GeoDatabase struct {
	// dependencies
	configuredPath string // geo.database_file
	provider       string // "" when nothing is downloaded
	directory      string // holds <database name>.mmdb
	databaseNames  []string

	// state
	// current is not closed when another takes its place: a request may still look
	// something up in it. The files are unmapped once nobody holds it.
	current     atomic.Pointer[loadedDatabase] // nil: none was found
	reloadLock  sync.Mutex
	lastFailure *atomic.Pointer[failedDownload]
}

// loadedDatabase is one set of open files.
type loadedDatabase struct {
	// The bundled database, or one like it at geo.database_file.
	country *maxminddb.Reader
	asn     *maxminddb.Reader

	// Downloaded databases, in the order of the config: the first that has a field
	// wins. provider is "" for a bundled one.
	provider       string
	readers        []*maxminddb.Reader
	databaseNames  []string
	optionalFields []string

	source     string
	builtAt    time.Time
	paths      []string
	modifiedAt []time.Time // of paths
}

// failedDownload is why and when the last download failed.
type failedDownload struct {
	errorCode string // geo.DownloadError...
	at        time.Time
}

// OpenGeoDatabase opens the country database at path, and asn.mmdb next to it. Without
// a file there it takes the one of the container image. The GeoDatabase works with an
// error too: every address is unknown then.
func OpenGeoDatabase(path string) (*GeoDatabase, error) {
	d := &GeoDatabase{configuredPath: path, lastFailure: new(atomic.Pointer[failedDownload])}
	err := d.reload()
	return d, err
}

// openDownloadedDatabases opens what was downloaded into directory. Until the first
// download it takes the database OpenGeoDatabase finds for path, so nobody knows less
// with a token than without one.
func openDownloadedDatabases(provider, directory string, databaseNames []string, path string) (*GeoDatabase, error) {
	d := &GeoDatabase{
		configuredPath: path,
		provider:       provider,
		directory:      directory,
		databaseNames:  append([]string(nil), databaseNames...),
		lastFailure:    new(atomic.Pointer[failedDownload]),
	}
	err := d.reload()
	return d, err
}

// bundledFiles are the files of the bundled kind: those at path, else those of the
// container image.
func bundledFiles(path string) (country, asn string) {
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			return path, filepath.Join(filepath.Dir(path), "asn.mmdb")
		}
	}
	return filepath.Join(imageDirectory, "country.mmdb"), filepath.Join(imageDirectory, "asn.mmdb")
}

// modificationTimes has a zero time for a file that is not there.
func modificationTimes(paths []string) []time.Time {
	times := make([]time.Time, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			times = append(times, time.Time{})
			continue
		}
		times = append(times, info.ModTime())
	}
	return times
}

// Lookup runs on the way of every request: it reads mapped files and opens no
// connection.
func (d *GeoDatabase) Lookup(addr netip.Addr) geo.GeoInfo {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return geo.UnknownGeo
	}
	var loaded *loadedDatabase
	if d != nil {
		loaded = d.current.Load()
	}
	switch {
	case loaded == nil:
		return database_record.WithoutDatabase(addr)
	case loaded.provider != "":
		return database_record.LookupDownloaded(loaded.provider, loaded.readers, addr)
	default:
		return database_record.LookupBundled(loaded.country, loaded.asn, addr)
	}
}

// DatabaseSource describes the files in use and the last download.
func (d *GeoDatabase) DatabaseSource() geo.DatabaseSource {
	if d == nil {
		return geo.DatabaseSource{}
	}
	source := geo.DatabaseSource{Provider: d.provider, Downloads: d.provider != ""}
	if source.Provider == "" {
		source.Provider = cgeo.DBIP
	}
	if loaded := d.current.Load(); loaded != nil {
		source.Loaded, source.Source, source.BuiltAt = true, loaded.source, loaded.builtAt
		if loaded.provider != "" {
			source.Databases = append([]string(nil), loaded.databaseNames...)
			source.OptionalFields = append([]string(nil), loaded.optionalFields...)
			for _, modifiedAt := range loaded.modifiedAt {
				if modifiedAt.After(source.RefreshedAt) {
					source.RefreshedAt = modifiedAt.UTC()
				}
			}
		}
	}
	if failure := d.lastFailure.Load(); failure != nil {
		source.LastError, source.LastErrorAt = failure.errorCode, failure.at
	}
	return source
}

func (d *GeoDatabase) isLoaded() bool { return d != nil && d.current.Load() != nil }

// reload opens the files again when they changed.
func (d *GeoDatabase) reload() error {
	d.reloadLock.Lock()
	defer d.reloadLock.Unlock()
	if names, paths := d.downloadedFiles(); len(paths) > 0 {
		return d.reloadDownloadedDatabases(names, paths)
	}
	countryPath, asnPath := bundledFiles(d.configuredPath)
	paths := []string{countryPath, asnPath}
	modifiedAt := modificationTimes(paths)
	if d.current.Load().sameFiles(paths, modifiedAt) {
		return nil
	}
	country, err := maxminddb.Open(countryPath)
	if err != nil {
		d.current.Store(nil)
		return fmt.Errorf("geo: %w", err)
	}
	loaded := &loadedDatabase{country: country, paths: paths, modifiedAt: modifiedAt}
	if asn, err := maxminddb.Open(asnPath); err == nil {
		loaded.asn = asn
	}
	loaded.source = country.Metadata.DatabaseType
	if description := country.Metadata.Description["en"]; description != "" && !strings.Contains(loaded.source, description) {
		loaded.source = description
	}
	loaded.builtAt = time.Unix(int64(country.Metadata.BuildEpoch), 0).UTC()
	d.current.Store(loaded)
	return nil
}

func (d *GeoDatabase) reloadDownloadedDatabases(names, paths []string) error {
	modifiedAt := modificationTimes(paths)
	if d.current.Load().sameFiles(paths, modifiedAt) {
		return nil
	}
	loaded := &loadedDatabase{provider: d.provider, databaseNames: names, paths: paths, modifiedAt: modifiedAt}
	for _, path := range paths {
		reader, err := maxminddb.Open(path)
		if err != nil {
			loaded.close()
			// What is open stays in use. The updater only brings files it checked.
			return fmt.Errorf("geo: open %s: %w", filepath.Base(path), err)
		}
		loaded.readers = append(loaded.readers, reader)
		builtAt := time.Unix(int64(reader.Metadata.BuildEpoch), 0).UTC()
		if loaded.builtAt.IsZero() || builtAt.Before(loaded.builtAt) {
			loaded.builtAt = builtAt
		}
	}
	loaded.source = strings.Join(names, ", ")
	loaded.optionalFields = database_record.OptionalFieldsOf(d.provider, loaded.readers)
	d.current.Store(loaded)
	return nil
}

// downloadedFiles are those that exist, in the order of the config.
func (d *GeoDatabase) downloadedFiles() (names, paths []string) {
	if d.provider == "" {
		return nil, nil
	}
	for _, name := range d.databaseNames {
		p := filepath.Join(d.directory, name+".mmdb")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			names, paths = append(names, name), append(paths, p)
		}
	}
	return names, paths
}

func (l *loadedDatabase) sameFiles(paths []string, modifiedAt []time.Time) bool {
	return l != nil && slices.Equal(l.paths, paths) && slices.EqualFunc(l.modifiedAt, modifiedAt, time.Time.Equal)
}

func (l *loadedDatabase) close() {
	if l.country != nil {
		l.country.Close()
	}
	if l.asn != nil {
		l.asn.Close()
	}
	for _, r := range l.readers {
		r.Close()
	}
}

var (
	_ geo.Geo                    = (*GeoDatabase)(nil)
	_ geo.ProvidesDatabaseSource = (*GeoDatabase)(nil)
)
