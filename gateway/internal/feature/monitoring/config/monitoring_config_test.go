package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract"
)

func parse(t *testing.T, raw string) *MonitoringConfig {
	t.Helper()
	m := new(MonitoringConfig)
	if err := json.Unmarshal([]byte(raw), m); err != nil {
		t.Fatal(err)
	}
	m.SetDefaults()
	return m
}

// The monitoring is on without settings, and so is the request ring (MVP-21, MVP-22).
func TestDefaults(t *testing.T) {
	m := parse(t, `{}`)
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	if !m.On() || !m.HostOn() || m.Keep != (KeepConfig{6, 48, 14}) || m.Mounts != nil || m.Interfaces != nil {
		t.Errorf("monitoring defaults: %+v", m)
	}
	if r := m.Requests; !m.RequestsOn() || r.KeepHours != 720 || r.MaxSizeMB != 512 {
		t.Errorf("requests defaults: %+v", r)
	}
	if m.Websites != (WebsitesConfig{MaxTracked: 32, TopLists: TopListsFull}) {
		t.Errorf("websites defaults: %+v", m.Websites)
	}
}

// Switched off, the monitoring takes the server and the request ring with it.
func TestOff(t *testing.T) {
	for _, raw := range []string{`{"enabled": false}`, `{"enabled": false, "requests": {"keep_hours": 12}}`} {
		m := parse(t, raw)
		if err := m.Check(); err != nil || m.On() || m.HostOn() || m.RequestsOn() {
			t.Errorf("%s: %v, %+v", raw, err, m)
		}
	}
}

func TestValidSettings(t *testing.T) {
	for _, raw := range []string{
		`{"enabled": true, "host": true, "mounts": ["/", "/var/lib/schild", "/srv/www"], "interfaces": ["eth0", "ens3", "wg0"], "keep": {"ten_seconds_hours": 24, "minute_hours": 168, "ten_minute_days": 90}}`,
		`{"host": false, "keep": {"ten_seconds_hours": 1, "minute_hours": 24, "ten_minute_days": 1}}`,
		`{"keep": {"ten_seconds_hours": 12, "minute_hours": 12}}`,
		`{"keep": {"ten_seconds_hours": 1, "minute_hours": 6}}`,
		`{"requests": {"enabled": true, "keep_hours": 24, "max_size_mb": 1024}}`,
		`{"requests": {"enabled": false}}`,
		`{"requests": {"keep_hours": 1, "max_size_mb": 16}}`,
		`{"requests": {"max_size_mb": 4096}}`,
		`{"websites": {"max_tracked": 4096, "top_lists": "small", "top_lists_active_cap": 4096, "max_size_mb": 65536}}`,
		`{"websites": {"max_tracked": 1, "top_lists": "off"}}`,
		`{"interfaces": ["enp0s31f6-long1"]}`,
	} {
		if err := parse(t, raw).Check(); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestRefusedSettings(t *testing.T) {
	var many []string
	for i := range 17 {
		many = append(many, fmt.Sprintf("m%02d", i))
	}
	manyInterfaces, _ := json.Marshal(many)
	manyMounts := strings.ReplaceAll(string(manyInterfaces), `"m`, `"/m`)
	for _, c := range []struct{ raw, key string }{
		{`{"keep": {"ten_seconds_hours": -1}}`, "monitoring.keep.ten_seconds_hours"},
		{`{"keep": {"ten_seconds_hours": 25}}`, "monitoring.keep.ten_seconds_hours"},
		{`{"keep": {"minute_hours": 5}}`, "monitoring.keep.minute_hours"},
		{`{"keep": {"minute_hours": 169}}`, "monitoring.keep.minute_hours"},
		{`{"keep": {"ten_minute_days": -1}}`, "monitoring.keep.ten_minute_days"},
		{`{"keep": {"ten_minute_days": 91}}`, "monitoring.keep.ten_minute_days"},
		{`{"keep": {"ten_seconds_hours": 24, "minute_hours": 12}}`, "monitoring.keep: "},
		{`{"keep": {"minute_hours": 168, "ten_minute_days": 2}}`, "monitoring.keep: "},
		{`{"keep": {"ten_minute_days": 1}}`, "monitoring.keep: "}, // with the default of minute_hours, 48
		{`{"mounts": []}`, "monitoring.mounts"},
		{`{"mounts": ["var/lib"]}`, "monitoring.mounts"},
		{`{"mounts": ["/a b"]}`, "monitoring.mounts"},
		{`{"mounts": ["/` + strings.Repeat("a", 512) + `"]}`, "monitoring.mounts"},
		{`{"mounts": ["/", "/"]}`, "monitoring.mounts"},
		{`{"mounts": ` + manyMounts + `}`, "monitoring.mounts"},
		{`{"interfaces": []}`, "monitoring.interfaces"},
		{`{"interfaces": [""]}`, "monitoring.interfaces"},
		{`{"interfaces": ["enp0s31f6-very-long"]}`, "monitoring.interfaces"},
		{`{"interfaces": ["../eth0"]}`, "monitoring.interfaces"},
		{`{"interfaces": ["eth0", "eth0"]}`, "monitoring.interfaces"},
		{`{"interfaces": ` + string(manyInterfaces) + `}`, "monitoring.interfaces"},
		{`{"requests": {"keep_hours": -1}}`, "monitoring.requests.keep_hours"},
		{`{"requests": {"keep_hours": 721}}`, "monitoring.requests.keep_hours"},
		{`{"requests": {"max_size_mb": 15}}`, "monitoring.requests.max_size_mb"},
		{`{"requests": {"max_size_mb": 4097}}`, "monitoring.requests.max_size_mb"},
		{`{"enabled": false, "requests": {"max_size_mb": 4097}}`, "monitoring.requests.max_size_mb"},
		{`{"enabled": false, "requests": {"enabled": true}}`, "monitoring.requests.enabled"},
		{`{"websites": {"max_tracked": -1}}`, "monitoring.websites.max_tracked"},
		{`{"websites": {"max_tracked": 4097}}`, "monitoring.websites.max_tracked"},
		{`{"websites": {"top_lists": "huge"}}`, "monitoring.websites.top_lists"},
		{`{"websites": {"top_lists_active_cap": -1}}`, "monitoring.websites.top_lists_active_cap"},
		{`{"websites": {"max_tracked": 4096, "top_lists_active_cap": 4097}}`, "monitoring.websites.top_lists_active_cap"},
		{`{"websites": {"top_lists_active_cap": 33}}`, "monitoring.websites.top_lists_active_cap"}, // above the default of max_tracked
		{`{"websites": {"max_size_mb": -1}}`, "monitoring.websites.max_size_mb"},
		{`{"websites": {"max_size_mb": 65537}}`, "monitoring.websites.max_size_mb"},
	} {
		err := parse(t, c.raw).Check()
		if contract.CodeOf(err) != contract.CodeConfig || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%.80s: %v, want an error that names %s", c.raw, err, c.key)
		}
	}
}

// Every setting is compared, and a default written out is no change.
func TestChangedKeys(t *testing.T) {
	now := parse(t, `{}`)
	if keys := now.ChangedKeys(parse(t, `{"enabled": true, "host": true, "keep": {"minute_hours": 48}, "requests": {"enabled": true}, "websites": {"top_lists": "full"}}`)); keys != nil {
		t.Errorf("the defaults written out change %v", keys)
	}
	all := now.ChangedKeys(parse(t, `{"enabled": false, "host": false, "mounts": ["/"], "interfaces": ["eth0"], "keep": {"ten_seconds_hours": 1, "minute_hours": 24, "ten_minute_days": 2},
		"requests": {"enabled": false, "keep_hours": 1, "max_size_mb": 16}, "websites": {"max_tracked": 1, "top_lists": "off", "top_lists_active_cap": 1, "max_size_mb": 1}}`))
	var want []string
	var keysOf func(prefix string, of reflect.Type)
	keysOf = func(prefix string, of reflect.Type) {
		for i := range of.NumField() {
			f := of.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Type.Kind() == reflect.Struct {
				keysOf(prefix+name+".", f.Type)
				continue
			}
			want = append(want, prefix+name)
		}
	}
	keysOf("monitoring.", reflect.TypeFor[MonitoringConfig]())
	slices.Sort(want)
	if !slices.Equal(all, want) {
		t.Errorf("changed %v, want %v", all, want)
	}
}
