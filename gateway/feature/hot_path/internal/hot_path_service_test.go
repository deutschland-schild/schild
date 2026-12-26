package internal

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/geo"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/internal/request_path"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// notesCalls is a module with a stage that lets every request go on and writes down when it
// was asked.
type notesCalls struct {
	modules.SchildService
	calls *[]string
}

func (n notesCalls) note(call string) { *n.calls = append(*n.calls, call) }

type (
	geoModule              struct{ notesCalls }
	allowlistModule        struct{ notesCalls }
	accessLockModule       struct{ notesCalls }
	crawlersModule         struct{ notesCalls }
	blockedAddressesModule struct{ notesCalls }
	behaviourModule        struct{ notesCalls }
	humanCheckModule       struct{ notesCalls }
	inspectModule          struct{ notesCalls }
)

func (m geoModule) Lookup(netip.Addr) geo.GeoInfo {
	m.note("geo")
	return geo.UnknownGeo
}

func (m allowlistModule) Lookup(netip.Addr, string, time.Time) allowlist.OwnAddress {
	m.note("allowlist")
	return allowlist.OwnAddress{}
}

func (m accessLockModule) AnswerLockedWebsite(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	m.note("accesslock")
	return hot_path.StageResult{}
}

func (m crawlersModule) AnswerCrawler(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	m.note("crawlers")
	return hot_path.StageResult{}
}

func (m blockedAddressesModule) AnswerBlockedAddress(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	m.note("blocked_addresses")
	return hot_path.StageResult{}
}

func (m behaviourModule) Answer(*http.Request, hot_path.RequestFacts) (hot_path.WatchedRequest, hot_path.StageResult) {
	m.note("behaviour")
	return m, hot_path.StageResult{}
}
func (m behaviourModule) AnswerInspected(*http.Request, hot_path.InspectedRequest) hot_path.StageResult {
	m.note("behaviour inspected")
	return hot_path.StageResult{}
}
func (m behaviourModule) Finished(hot_path.FinishedRequest) { m.note("behaviour finished") }

func (m humanCheckModule) AnswerEndpoint(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	m.note("humancheck endpoint")
	return hot_path.StageResult{}
}
func (m humanCheckModule) Answer(*http.Request, hot_path.RequestFacts, bool) hot_path.StageResult {
	m.note("humancheck")
	return hot_path.StageResult{}
}

type groupModule struct {
	notesCalls
	inService, leaving bool
}

func (m groupModule) InService() bool { return m.inService }
func (m groupModule) Leaving() bool   { return m.leaving }

// TestGroupDecidesAboutTraffic: the balancer sees 503 while the gateway is out of service,
// and every answer of one that leaves ends its connection. A gateway alone serves.
func TestGroupDecidesAboutTraffic(t *testing.T) {
	for name, tc := range map[string]struct {
		builtModules modules.BuiltModules
		status       int
		connection   string
	}{
		"alone":          {nil, http.StatusOK, ""},
		"in service":     {modules.BuiltModules{groupModule{inService: true}}, http.StatusOK, ""},
		"not in step":    {modules.BuiltModules{groupModule{}}, http.StatusServiceUnavailable, ""},
		"leaves traffic": {modules.BuiltModules{groupModule{leaving: true}}, http.StatusServiceUnavailable, "close"},
	} {
		t.Run(name, func(t *testing.T) {
			resolver, _ := clientip.New(nil, nil)
			g := request_path.New(request_path.Settings{Mode: decide.ModeAutoblock, Resolver: resolver})
			s := NewHotPathService(config.HotPathConfig{}, &HotPathState{Gate: g, metrics: metrics.NoMetrics.Metrics()}, resolver)
			if err := s.Connect(append(slices.Clone(tc.builtModules), test_config.Storage(nil))); err != nil {
				t.Fatal(err)
			}
			s.TakeOver()
			w := httptest.NewRecorder()
			g.Handler(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("GET", request_path.ReadyPath, nil))
			if w.Code != tc.status || w.Header().Get("Connection") != tc.connection {
				t.Errorf("status %d, Connection %q, want %d, %q", w.Code, w.Header().Get("Connection"), tc.status, tc.connection)
			}
		})
	}
}

func (m inspectModule) Ready() bool { return true }
func (m inspectModule) Inspect(*http.Request, hot_path.InspectRequest) (hot_path.Inspection, error) {
	m.note("inspect")
	return nothingFound{}, nil
}

type nothingFound struct{}

func (nothingFound) Findings() hot_path.InspectionFindings { return hot_path.InspectionFindings{} }
func (nothingFound) Parameters() []string                  { return nil }
func (nothingFound) Body() (io.Reader, error)              { return nil, nil }
func (nothingFound) BodyBytes() int64                      { return 0 }
func (nothingFound) Duration() time.Duration               { return 0 }
func (nothingFound) Close() error                          { return nil }

type clusterWithRules struct {
	groupModule
	value string
	err   error
}

func (m clusterWithRules) ValueInCluster(string) (json.RawMessage, error) {
	return json.RawMessage(m.value), m.err
}

// TestWithoutRulesInTheBuild: a build without the module waf passes requests, unless its cluster
// has rules switched on, or it cannot tell.
func TestWithoutRulesInTheBuild(t *testing.T) {
	for name, tc := range map[string]struct {
		builtModules modules.BuiltModules
		passes       bool
	}{
		"alone":               {nil, true},
		"nobody set anything": {modules.BuiltModules{clusterWithRules{}}, true},
		"rules off":           {modules.BuiltModules{clusterWithRules{value: `{"crs":{"state":"off"}}`}}, true},
		"rules on":            {modules.BuiltModules{clusterWithRules{value: `{"crs":{"state":"detect"}}`}}, false},
		"not known":           {modules.BuiltModules{clusterWithRules{err: errors.New("disk")}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			resolver, _ := clientip.New(nil, nil)
			g := request_path.New(request_path.Settings{Mode: decide.ModeAutoblock, Resolver: resolver})
			s := NewHotPathService(config.HotPathConfig{}, &HotPathState{Gate: g, metrics: metrics.NoMetrics.Metrics(), log: slog.New(slog.DiscardHandler)}, resolver)
			if err := s.Connect(tc.builtModules); err != nil {
				t.Fatal(err)
			}
			s.TakeOver()
			g.SetReady(true)
			passed := false
			w := httptest.NewRecorder()
			g.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
			if passed != tc.passes || s.Loaded() != tc.passes || (w.Code == http.StatusServiceUnavailable) == tc.passes {
				t.Errorf("passed %v, status %d, loaded %v", passed, w.Code, s.Loaded())
			}
		})
	}
}

// TestBuildWithoutAStage: a build without one of the modules, or without any, passes its
// stage as if it had nothing to say. The others are asked in the same order.
func TestBuildWithoutAStage(t *testing.T) {
	var calls []string
	n := notesCalls{calls: &calls}
	all := modules.BuiltModules{humanCheckModule{n}, behaviourModule{n}, blockedAddressesModule{n}, crawlersModule{n}, accessLockModule{n}, allowlistModule{n}, geoModule{n}, inspectModule{n}}
	order := []string{"geo", "allowlist", "accesslock", "humancheck endpoint", "crawlers", "blocked_addresses", "behaviour", "humancheck", "inspect", "behaviour inspected", "website", "behaviour finished"}
	website := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.note("website") })

	for name, tc := range map[string]struct {
		builtModules modules.BuiltModules
		gone         []string
	}{
		"every stage":               {all, nil},
		"without humancheck":        {all[1:], []string{"humancheck endpoint", "humancheck"}},
		"without behaviour":         {slices.Delete(slices.Clone(all), 1, 2), []string{"behaviour", "behaviour inspected", "behaviour finished"}},
		"without blocked_addresses": {slices.Delete(slices.Clone(all), 2, 3), []string{"blocked_addresses"}},
		"without crawlers":          {slices.Delete(slices.Clone(all), 3, 4), []string{"crawlers"}},
		"without accesslock":        {slices.Delete(slices.Clone(all), 4, 5), []string{"accesslock"}},
		"without allowlist":         {slices.Delete(slices.Clone(all), 5, 6), []string{"allowlist"}},
		"without geo":               {slices.Delete(slices.Clone(all), 6, 7), []string{"geo"}},
		"without waf":               {all[:7], []string{"inspect"}},
		"without any":               {nil, slices.DeleteFunc(slices.Clone(order), func(call string) bool { return call == "website" })},
	} {
		t.Run(name, func(t *testing.T) {
			resolver, _ := clientip.New(nil, nil)
			g := request_path.New(request_path.Settings{Mode: decide.ModeAutoblock, Resolver: resolver})
			s := NewHotPathService(config.HotPathConfig{}, &HotPathState{Gate: g, metrics: metrics.NoMetrics.Metrics()}, resolver)
			if err := s.Connect(append(slices.Clone(tc.builtModules), test_config.Storage(nil))); err != nil {
				t.Fatal(err)
			}
			s.TakeOver()
			calls = nil
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = "203.0.113.7:4444"
			g.Handler(website).ServeHTTP(w, r)
			want := slices.DeleteFunc(slices.Clone(order), func(call string) bool { return slices.Contains(tc.gone, call) })
			if w.Code != http.StatusOK || !slices.Equal(calls, want) {
				t.Errorf("status %d\ngot  %q\nwant %q", w.Code, calls, want)
			}
		})
	}
}
