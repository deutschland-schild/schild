package impl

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

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/oschwald/maxminddb-golang/v2"
)

// imageDirectory is where the container image has its database. It lies outside the
// data volume: a volume mounted on /var/lib/schild would hide it.
const imageDirectory = "/usr/share/schild/geo"

// GeoDatabase finds what is known of an address. Its files are replaced while it is
// in use.
type GeoDatabase struct {
	// dependencies
	configuredPath string // geo.db_path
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
	// The bundled database, or one like it at geo.db_path.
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

// bundledRecord is what DB-IP Lite knows of an address. The net class is only in the
// database for tests.
type bundledRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	ASN      uint32 `maxminddb:"autonomous_system_number"`
	ASOrg    string `maxminddb:"autonomous_system_organization"`
	NetClass string `maxminddb:"schild_net_class"`
}

// cgnatRange is shared by the customers of a provider (RFC 6598).
var cgnatRange = netip.MustParsePrefix("100.64.0.0/10")

// netClassWords are looked for in the name of who runs the network, from top to bottom.
var netClassWords = []struct {
	class string
	words []string
}{
	{"tor", []string{"tor exit", "torservers", "tor project"}},
	{"vpn", []string{" vpn", "vpn ", "mullvad", "nordvpn", "proton ag", "expressvpn", "private internet access"}},
	{"education", []string{"university", "universitaet", "universität", "hochschule", "college", "dfn", "research and education", "school"}},
	{"government", []string{"government", "bundes", "ministry", "ministerium", "landesamt", "itzbund"}},
	{"mobile", []string{"mobile", "wireless", "cellular", "vodafone gmbh", "telefonica germany", "o2 "}},
	{"hosting", []string{"hosting", "cloud", "server", "datacenter", "data center", "amazon", "aws", "google llc", "microsoft",
		"hetzner", "ovh", "digitalocean", "linode", "akamai", "contabo", "scaleway", "ionos", "strato", "alibaba", "tencent",
		"oracle", "vultr", "leaseweb", "netcup", "m247", "choopa", "colocrossing"}},
	{"residential", []string{"telekom", "kabel", "vodafone", "comcast", "telecom", "broadband", "dsl", "fiber", "versatel", "netcologne", "1&1"}},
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

// guessNetClass goes by the name of who runs the network, for databases that know no
// class. It is coarse, and "unknown" is an honest answer.
func guessNetClass(addr netip.Addr, asOrg string) string {
	if cgnatRange.Contains(addr) {
		return "cgnat"
	}
	o := " " + strings.ToLower(asOrg) + " "
	if strings.TrimSpace(o) == "" {
		return "unknown"
	}
	for _, cw := range netClassWords {
		for _, w := range cw.words {
			if strings.Contains(o, w) {
				return cw.class
			}
		}
	}
	return "unknown"
}

// Lookup runs on the way of every request: it reads mapped files and opens no
// connection.
func (d *GeoDatabase) Lookup(addr netip.Addr) modules.GeoInfo {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return modules.UnknownGeo
	}
	info := modules.UnknownGeo
	if d != nil {
		if loaded := d.current.Load(); loaded != nil && loaded.provider != "" {
			record, mapped := lookupRecord(loaded.provider, loaded.readers, addressInDatabase(addr))
			return geoInfoFromRecord(addr, record, mapped)
		} else if loaded != nil {
			ip := addressInDatabase(addr)
			var record bundledRecord
			if err := loaded.country.Lookup(ip).Decode(&record); err == nil {
				if record.Country.ISOCode != "" {
					info.Country = strings.ToUpper(record.Country.ISOCode)
				}
				info.City = record.City.Names["en"]
				info.ASN, info.ASOrg = record.ASN, record.ASOrg
				if record.NetClass != "" {
					info.NetClass = record.NetClass
				}
			}
			if loaded.asn != nil {
				var asnRecord bundledRecord
				if err := loaded.asn.Lookup(ip).Decode(&asnRecord); err == nil && asnRecord.ASN != 0 {
					info.ASN, info.ASOrg = asnRecord.ASN, asnRecord.ASOrg
				}
			}
		}
	}
	if info.ASN > largestEventASN {
		info.ASN = 0
	}
	if len(info.Country) != 2 {
		info.Country = cgeo.UnknownCountry
	}
	if info.NetClass == "unknown" {
		info.NetClass = guessNetClass(addr, info.ASOrg)
	}
	return info
}

// SourceInfo describes the files in use and the last download.
func (d *GeoDatabase) SourceInfo() modules.GeoSource {
	if d == nil {
		return modules.GeoSource{}
	}
	source := modules.GeoSource{Provider: d.provider, Downloads: d.provider != ""}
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
	loaded.optionalFields = optionalFieldsOf(d.provider, loaded.readers)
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
