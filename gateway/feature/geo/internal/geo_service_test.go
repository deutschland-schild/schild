package internal

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	cgeo "github.com/deutschland-schild/schild/contract/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo"
	"github.com/deutschland-schild/schild/gateway/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/feature/geo/internal/database_record"
	"github.com/deutschland-schild/schild/gateway/feature/geo/internal/test_databases"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited too long: %s", what)
		}
	}
}

// reloads are the services of one directory, as a reload makes them.
type reloads struct {
	t      *testing.T
	shared *GeoState
	srv    *httptest.Server
	logs   *logBuf
	cfg    config.GeoConfig
}

func newReloads(t *testing.T, answer http.HandlerFunc) *reloads {
	t.Helper()
	r := &reloads{t: t, shared: NewGeoState(), srv: httptest.NewServer(answer), logs: &logBuf{}}
	t.Cleanup(r.srv.Close)
	root := t.TempDir()
	token := filepath.Join(root, "token")
	if err := os.WriteFile(token, []byte(testIPInfoToken), 0o600); err != nil {
		t.Fatal(err)
	}
	r.cfg = config.GeoConfig{DatabaseFile: filepath.Join(root, "geo", "geo.mmdb"), Provider: cgeo.IPInfo, TokenFile: token, Databases: []string{"ipinfo_lite"}, AutoUpdateInterval: caddy.Duration(24 * time.Hour)}
	return r
}

func (r *reloads) load(cfg config.GeoConfig) *GeoService {
	s := NewGeoService(cfg, r.shared, slog.New(slog.NewTextHandler(r.logs, nil)))
	if s.updater != nil {
		s.updater.baseURL, s.updater.client = r.srv.URL, r.srv.Client()
	}
	r.t.Cleanup(s.Stop)
	return s
}

// oneDownloadAtOnce fails the test when a download begins before the one before has ended. It
// counts where the updater does, from the request to the closed body: the server hears only later
// that a client has gone, when the next download may rightly run already.
type oneDownloadAtOnce struct {
	t         *testing.T
	transport http.RoundTripper
	running   atomic.Int64
}

func (o *oneDownloadAtOnce) RoundTrip(req *http.Request) (*http.Response, error) {
	if o.running.Add(1) > 1 {
		o.t.Error("two updaters download at once")
	}
	ended := sync.OnceFunc(func() { o.running.Add(-1) })
	resp, err := o.transport.RoundTrip(req)
	if err != nil {
		ended()
		return nil, err
	}
	resp.Body = &downloadBody{ReadCloser: resp.Body, ended: ended}
	return resp, nil
}

type downloadBody struct {
	io.ReadCloser
	ended func()
}

func (b *downloadBody) Close() error {
	defer b.ended()
	return b.ReadCloser.Close()
}

// TestUpdatersTakeTurns: in a reload the new instance starts before the old one
// stops. Its updater waits for the old one: it neither downloads at the same
// time nor deletes the file the old one is writing. A download the reload
// stopped is no failure of the provider, so the new instance starts at once.
func TestUpdatersTakeTurns(t *testing.T) {
	db := test_databases.IPInfoLite(t, test_databases.BuiltAt, nil)
	var requests atomic.Int64
	r := newReloads(t, func(w http.ResponseWriter, req *http.Request) {
		if requests.Add(1) > 1 {
			_, _ = w.Write(db)
			return
		}
		_, _ = w.Write(db[:100])
		w.(http.Flusher).Flush()
		<-req.Context().Done() // the first download hangs
	})
	r.srv.Client().Transport = &oneDownloadAtOnce{t: t, transport: r.srv.Client().Transport}
	temps := func() int {
		found, _ := filepath.Glob(filepath.Join(downloadDirectory(r.cfg), ".*"+temporaryFileMarker+"*"))
		return len(found)
	}
	before, after := r.load(r.cfg), r.load(r.cfg)
	before.Start()
	waitFor(t, "the first download", func() bool { return temps() == 1 })
	after.Start()
	time.Sleep(100 * time.Millisecond) // time for a mistake
	if n := requests.Load(); n != 1 || temps() != 1 {
		t.Fatalf("%d requests and %d temp files while the old instance downloads, want 1 and 1", n, temps())
	}
	before.Stop()
	waitFor(t, "the download of the new instance", func() bool { return after.Lookup(probe).Country == "US" })
	if src := after.DatabaseSource(); src.LastError != "" || len(src.Databases) != 1 {
		t.Errorf("source %+v", src)
	}
	if n := temps(); n != 0 {
		t.Errorf("%d temp files left", n)
	}
}

// TestDownloadOfTheInstanceBefore: a file the old instance brought after the
// new one was made is in use in the new one, without another download.
func TestDownloadOfTheInstanceBefore(t *testing.T) {
	var requests atomic.Int64
	r := newReloads(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(test_databases.IPInfoLite(t, test_databases.BuiltAt, nil))
	})
	before, after := r.load(r.cfg), r.load(r.cfg)
	before.Start()
	waitFor(t, "the download", func() bool { return before.Lookup(probe).Country == "US" })
	if got := after.Lookup(probe).Country; got != "ZZ" {
		t.Fatalf("the new instance knows %s before its start", got)
	}
	after.Start()
	before.Stop()
	waitFor(t, "the new instance", func() bool { return after.Lookup(probe).Country == "US" })
	if n := requests.Load(); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
	// A late request of the old config still gets an answer.
	runtime.GC()
	if got := before.Lookup(probe).Country; got != "US" {
		t.Errorf("the old instance knows %s after Stop", got)
	}
}

// TestFailureOutlivesAReload: the overview still names the failure after a
// reload, and the reload asks the provider no sooner. Other settings are a new
// try.
func TestFailureOutlivesAReload(t *testing.T) {
	var requests atomic.Int64
	r := newReloads(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "no", http.StatusForbidden)
	})
	before := r.load(r.cfg)
	before.Start()
	waitFor(t, "the failure", func() bool { return before.DatabaseSource().LastError == geo.DownloadErrorTokenRejected })
	after := r.load(r.cfg)
	after.Start()
	before.Stop()
	time.Sleep(100 * time.Millisecond) // time for a mistake
	if src := after.DatabaseSource(); src.LastError != geo.DownloadErrorTokenRejected || src.LastErrorAt.IsZero() {
		t.Errorf("source after a reload %+v", src)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("%d requests after a reload, want 1", n)
	}
	other := r.cfg
	other.AutoUpdateInterval = caddy.Duration(12 * time.Hour)
	changed := r.load(other)
	changed.Start()
	after.Stop()
	waitFor(t, "a try with the new settings", func() bool { return requests.Load() == 2 })
}

// TestFailureEndsWithItsProvider: a config that downloads nothing does not show the
// failure of the provider before it.
func TestFailureEndsWithItsProvider(t *testing.T) {
	r := newReloads(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	before := r.load(r.cfg)
	before.Start()
	waitFor(t, "the failure", func() bool { return before.DatabaseSource().LastError == geo.DownloadErrorTokenRejected })
	after := r.load(config.GeoConfig{DatabaseFile: r.cfg.DatabaseFile, Provider: cgeo.DBIP})
	after.Start()
	before.Stop()
	if src := after.DatabaseSource(); src.LastError != "" || !src.LastErrorAt.IsZero() {
		t.Errorf("source of the bundled database %+v", src)
	}
}

// TestNewTokenIsTriedAtOnce: after a failure a reload asks the provider at once
// when the token file changed.
func TestNewTokenIsTriedAtOnce(t *testing.T) {
	var requests atomic.Int64
	r := newReloads(t, func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_, _ = w.Write(test_databases.IPInfoLite(t, test_databases.BuiltAt, nil))
	})
	before := r.load(r.cfg)
	before.Start()
	waitFor(t, "the failure", func() bool { return before.DatabaseSource().LastError == geo.DownloadErrorTokenRejected })
	time.Sleep(20 * time.Millisecond) // the file has to be newer than the failure
	if err := os.WriteFile(r.cfg.TokenFile, []byte("another-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	after := r.load(r.cfg)
	after.Start()
	before.Stop()
	waitFor(t, "the download with the new token", func() bool { return after.Lookup(probe).Country == "US" })
}

// TestMissingDatabaseIsNotedOnce: the start says that there is no database or
// a broken one, a reload does not repeat it.
func TestMissingDatabaseIsNotedOnce(t *testing.T) {
	r := newReloads(t, http.NotFound)
	if _, ok := FindDatabaseFile(r.cfg.DatabaseFile); ok {
		t.Skip("a bundled geo database is installed on this machine")
	}
	r.cfg = config.GeoConfig{DatabaseFile: r.cfg.DatabaseFile, Provider: cgeo.DBIP}
	const missing, broken = "no geo database at", "geo database not loaded"
	reload := func(what string, wantMissing, wantBroken int) {
		t.Helper()
		s := r.load(r.cfg)
		if log := r.logs.String(); strings.Count(log, missing)+strings.Count(log, broken) > wantMissing+wantBroken {
			t.Errorf("%s: a config that did not start is in the log:\n%s", what, log)
		}
		s.Start()
		s.Stop()
		if log := r.logs.String(); strings.Count(log, missing) != wantMissing || strings.Count(log, broken) != wantBroken {
			t.Errorf("%s: want %d and %d notes:\n%s", what, wantMissing, wantBroken, log)
		}
	}
	reload("start", 1, 0)
	reload("reload", 1, 0)
	if err := os.MkdirAll(filepath.Dir(r.cfg.DatabaseFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.cfg.DatabaseFile, []byte("no database"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload("broken file", 1, 1)
	reload("reload with it", 1, 1)
	if err := WriteFixture(r.cfg.DatabaseFile); err != nil {
		t.Fatal(err)
	}
	reload("good file", 1, 1)
	if err := os.Remove(r.cfg.DatabaseFile); err != nil {
		t.Fatal(err)
	}
	reload("missing again", 2, 1)
}

// TestSwapDoesNotUnmapUnderALookup: a lookup that began before the file was
// replaced ends in the database it began with.
func TestSwapDoesNotUnmapUnderALookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "geo.mmdb")
	if err := WriteFixture(p); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGeoDatabase(p)
	if err != nil {
		t.Fatal(err)
	}
	held := db.current.Load() // what a lookup has in its hands
	if err := os.Chtimes(p, time.Time{}, time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	if err := db.reload(); err != nil {
		t.Fatal(err)
	}
	if db.current.Load() == held {
		t.Fatal("the changed file was not opened")
	}
	runtime.GC()
	if got := database_record.LookupBundled(held.country, nil, netip.MustParseAddr("203.0.113.42")); got.Country != "NL" {
		t.Errorf("the replaced database: %+v", got)
	}
}
