// Package geo derives country, ASN and net class of a visitor address from a
// bundled MaxMind-format database (DB-IP Lite country + ASN, CC BY 4.0,
// "IP Geolocation by DB-IP", https://db-ip.com) or, with geo.provider ipinfo
// or maxmind, from the provider database the gateway downloads with the
// operator's own token (FEAT-11). Lookups are local only:
// nothing is ever looked up at a third party (ADR-0003).
package geo

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/oschwald/maxminddb-golang/v2"
)

// ImageDir is where the image ships the geo database (outside the data
// volume, so mounting /var/lib/schild does not hide it).
const ImageDir = "/usr/share/schild/geo"

type record struct {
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

type dbs struct {
	country *maxminddb.Reader
	asn     *maxminddb.Reader
	// provider is set when downloaded databases (ipinfo, maxmind) are in
	// use; readers are in configuration order (the first that has a field
	// wins) and names their database ids.
	provider string
	readers  []*maxminddb.Reader
	names    []string
	optional []string
	source   string
	builtAt  time.Time
	paths    []string
	mtimes   []time.Time
}

func (c *dbs) close() {
	if c.country != nil {
		c.country.Close()
	}
	if c.asn != nil {
		c.asn.Close()
	}
	for _, r := range c.readers {
		r.Close()
	}
}

// DB is a hot-swappable geo database.
type DB struct {
	// cur is not closed when another takes its place: a request may still look
	// something up in it. The files are unmapped once nobody holds it.
	cur  atomic.Pointer[dbs]
	mu   sync.Mutex
	path string
	// Download providers (BYOK, FEAT-11): dir holds <database>.mmdb.
	provider  string
	dir       string
	databases []string
	refresh   *atomic.Pointer[refreshState]
}

// refreshState is the outcome of the last download (memory only).
type refreshState struct {
	lastError   string
	lastErrorAt time.Time
}

// Open loads the country database at path (and asn.mmdb next to it). If
// path does not exist, ImageDir/country.mmdb is tried. A missing database is
// not fatal: lookups return modules.UnknownGeo and SourceInfo reports it.
func Open(path string) (*DB, error) {
	d := &DB{path: path, refresh: new(atomic.Pointer[refreshState])}
	err := d.Reload()
	return d, err
}

// OpenProvider loads the downloaded databases of provider (ipinfo, maxmind)
// from dir (<database>.mmdb each). Until the first download succeeded the
// bundled DB-IP database at path is used, so lookups never get worse than
// without a token.
func OpenProvider(provider, dir string, databases []string, path string) (*DB, error) {
	d := &DB{path: path, provider: provider, dir: dir, databases: append([]string(nil), databases...),
		refresh: new(atomic.Pointer[refreshState])}
	err := d.Reload()
	return d, err
}

func candidates(path string) (country, asn string) {
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			return path, filepath.Join(filepath.Dir(path), "asn.mmdb")
		}
	}
	return filepath.Join(ImageDir, "country.mmdb"), filepath.Join(ImageDir, "asn.mmdb")
}

// providerFiles lists the downloaded databases that exist, in
// configuration order.
func (d *DB) providerFiles() (names, paths []string) {
	if d.provider == "" {
		return nil, nil
	}
	for _, name := range d.databases {
		p := filepath.Join(d.dir, name+".mmdb")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			names, paths = append(names, name), append(paths, p)
		}
	}
	return names, paths
}

func mtimes(paths []string) []time.Time {
	mt := make([]time.Time, 0, len(paths))
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			mt = append(mt, time.Time{})
			continue
		}
		mt = append(mt, st.ModTime())
	}
	return mt
}

func unchanged(old *dbs, paths []string, mt []time.Time) bool {
	if old == nil || len(old.paths) != len(paths) {
		return false
	}
	for i := range paths {
		if old.paths[i] != paths[i] || !old.mtimes[i].Equal(mt[i]) {
			return false
		}
	}
	return true
}

// Reload (re)opens the files if they changed.
func (d *DB) Reload() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if names, paths := d.providerFiles(); len(paths) > 0 {
		return d.reloadProvider(names, paths)
	}
	cp, ap := candidates(d.path)
	paths := []string{cp, ap}
	mt := mtimes(paths)
	if unchanged(d.cur.Load(), paths, mt) {
		return nil
	}
	n := &dbs{paths: paths, mtimes: mt}
	c, err := maxminddb.Open(cp)
	if err != nil {
		d.cur.Store(nil)
		return fmt.Errorf("geo: %w", err)
	}
	n.country = c
	if a, err := maxminddb.Open(ap); err == nil {
		n.asn = a
	}
	n.source = c.Metadata.DatabaseType
	if desc := c.Metadata.Description["en"]; desc != "" && !strings.Contains(n.source, desc) {
		n.source = desc
	}
	n.builtAt = time.Unix(int64(c.Metadata.BuildEpoch), 0).UTC()
	d.cur.Store(n)
	return nil
}

func (d *DB) reloadProvider(names, paths []string) error {
	mt := mtimes(paths)
	if unchanged(d.cur.Load(), paths, mt) {
		return nil
	}
	n := &dbs{provider: d.provider, names: names, paths: paths, mtimes: mt}
	for _, p := range paths {
		r, err := maxminddb.Open(p)
		if err != nil {
			n.close()
			// Keep what is loaded; the downloader only swaps in checked files.
			return fmt.Errorf("geo: open %s: %w", filepath.Base(p), err)
		}
		n.readers = append(n.readers, r)
		built := time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC()
		if n.builtAt.IsZero() || built.Before(n.builtAt) {
			n.builtAt = built
		}
	}
	n.source = strings.Join(names, ", ")
	n.optional = optionalFields(d.provider, n.readers)
	d.cur.Store(n)
	return nil
}

// Loaded reports whether a database is available.
func (d *DB) Loaded() bool { return d != nil && d.cur.Load() != nil }

// SourceInfo reports the geo source.
func (d *DB) SourceInfo() modules.GeoSource {
	if d == nil {
		return modules.GeoSource{}
	}
	s := modules.GeoSource{Provider: d.provider, Downloads: d.provider != ""}
	if s.Provider == "" {
		s.Provider = cgeo.DBIP
	}
	if c := d.cur.Load(); c != nil {
		s.Loaded, s.Source, s.BuiltAt = true, c.source, c.builtAt
		if c.provider != "" {
			s.Databases = append([]string(nil), c.names...)
			s.OptionalFields = append([]string(nil), c.optional...)
			for _, m := range c.mtimes {
				if m.After(s.RefreshedAt) {
					s.RefreshedAt = m.UTC()
				}
			}
		}
	}
	if r := d.refresh.Load(); r != nil {
		s.LastError, s.LastErrorAt = r.lastError, r.lastErrorAt
	}
	return s
}

// Lookup returns what is known about addr.
func (d *DB) Lookup(addr netip.Addr) modules.GeoInfo {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return modules.UnknownGeo
	}
	info := modules.UnknownGeo
	if d != nil {
		if c := d.cur.Load(); c != nil && c.provider != "" {
			n, mapped := lookupNorm(c.provider, c.readers, lookupAddr(addr))
			return infoFrom(addr, n, mapped)
		} else if c != nil {
			ip := lookupAddr(addr)
			var r record
			if err := c.country.Lookup(ip).Decode(&r); err == nil {
				if r.Country.ISOCode != "" {
					info.Country = strings.ToUpper(r.Country.ISOCode)
				}
				info.City = r.City.Names["en"]
				info.ASN, info.ASOrg = r.ASN, r.ASOrg
				if r.NetClass != "" {
					info.NetClass = r.NetClass
				}
			}
			if c.asn != nil {
				var ar record
				if err := c.asn.Lookup(ip).Decode(&ar); err == nil && ar.ASN != 0 {
					info.ASN, info.ASOrg = ar.ASN, ar.ASOrg
				}
			}
		}
	}
	if info.ASN > 16777215 {
		info.ASN = 0
	}
	if len(info.Country) != 2 {
		info.Country = "ZZ"
	}
	if info.NetClass == "unknown" {
		info.NetClass = Classify(addr, info.ASOrg)
	}
	return info
}

// ErrNoDB is returned by tools when no database is configured.
var ErrNoDB = errors.New("geo: no database")

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

var classWords = []struct {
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

// Classify guesses a net class from the address and the AS organisation.
// DB-IP Lite has no net class; this is a coarse heuristic and "unknown" is
// the honest default.
func Classify(addr netip.Addr, asOrg string) string {
	if cgnat.Contains(addr) {
		return "cgnat"
	}
	o := " " + strings.ToLower(asOrg) + " "
	if strings.TrimSpace(o) == "" {
		return "unknown"
	}
	for _, cw := range classWords {
		for _, w := range cw.words {
			if strings.Contains(o, w) {
				return cw.class
			}
		}
	}
	return "unknown"
}
