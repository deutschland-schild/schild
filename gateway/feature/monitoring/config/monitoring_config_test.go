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
	if !m.On() || !m.HostOn() || m.Keep != (KeepConfig{DefaultKeepTenSeconds, DefaultKeepMinute, DefaultKeepTenMinutes}) || m.Mounts != nil || m.Interfaces != nil {
		t.Errorf("monitoring defaults: %+v", m)
	}
	if r := m.Requests; !m.RequestsOn() || r.Keep != defaultRequestsKeep || r.MaxSize != 512<<20 {
		t.Errorf("requests defaults: %+v", r)
	}
	if m.Websites != (WebsitesConfig{MaxTracked: 32, TopLists: TopListsFull}) {
		t.Errorf("websites defaults: %+v", m.Websites)
	}
}

// Switched off, the monitoring takes the server and the request ring with it.
func TestOff(t *testing.T) {
	for _, raw := range []string{`{"enabled": false}`, `{"enabled": false, "requests": {"keep": "12h"}}`} {
		m := parse(t, raw)
		if err := m.Check(); err != nil || m.On() || m.HostOn() || m.RequestsOn() {
			t.Errorf("%s: %v, %+v", raw, err, m)
		}
	}
}

func TestValidSettings(t *testing.T) {
	for _, raw := range []string{
		`{"enabled": true, "host": true, "mounts": ["/", "/var/lib/schild", "/srv/www"], "interfaces": ["eth0", "ens3", "wg0"], "keep": {"ten_seconds": "24h", "minute": "168h", "ten_minutes": "90d"}}`,
		`{"host": false, "keep": {"ten_seconds": "1h", "minute": "24h", "ten_minutes": "1d"}}`,
		`{"keep": {"ten_seconds": "12h", "minute": "12h"}}`,
		`{"keep": {"ten_seconds": "1h", "minute": "6h"}}`,
		`{"requests": {"enabled": true, "keep": "24h", "max_size": 1073741824}}`,
		`{"requests": {"enabled": false}}`,
		`{"requests": {"keep": "1h", "max_size": 16777216}}`,
		`{"requests": {"max_size": 4294967296}}`,
		`{"websites": {"max_tracked": 4096, "top_lists": "small", "top_lists_active_cap": 4096, "max_size": 68719476736}}`,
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
		{`{"keep": {"ten_seconds": "-1h"}}`, "monitoring.keep.ten_seconds"},
		{`{"keep": {"ten_seconds": "25h"}}`, "monitoring.keep.ten_seconds"},
		{`{"keep": {"minute": "5h"}}`, "monitoring.keep.minute"},
		{`{"keep": {"minute": "169h"}}`, "monitoring.keep.minute"},
		{`{"keep": {"ten_minutes": "-1d"}}`, "monitoring.keep.ten_minutes"},
		{`{"keep": {"ten_minutes": "91d"}}`, "monitoring.keep.ten_minutes"},
		{`{"keep": {"ten_seconds": "24h", "minute": "12h"}}`, "monitoring.keep: "},
		{`{"keep": {"minute": "168h", "ten_minutes": "2d"}}`, "monitoring.keep: "},
		{`{"keep": {"ten_minutes": "1d"}}`, "monitoring.keep: "}, // with the default of minute, 48h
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
		{`{"requests": {"keep": "-1h"}}`, "monitoring.requests.keep"},
		{`{"requests": {"keep": "721h"}}`, "monitoring.requests.keep"},
		{`{"requests": {"max_size": 15000000}}`, "monitoring.requests.max_size"},
		{`{"requests": {"max_size": 4296015872}}`, "monitoring.requests.max_size"},
		{`{"enabled": false, "requests": {"max_size": 4296015872}}`, "monitoring.requests.max_size"},
		{`{"enabled": false, "requests": {"enabled": true}}`, "monitoring.requests"},
		{`{"websites": {"max_tracked": -1}}`, "monitoring.websites.max_tracked"},
		{`{"websites": {"max_tracked": 4097}}`, "monitoring.websites.max_tracked"},
		{`{"websites": {"top_lists": "huge"}}`, "monitoring.websites.top_lists"},
		{`{"websites": {"top_lists_active_cap": -1}}`, "monitoring.websites.top_lists_active_cap"},
		{`{"websites": {"max_tracked": 4096, "top_lists_active_cap": 4097}}`, "monitoring.websites.top_lists_active_cap"},
		{`{"websites": {"top_lists_active_cap": 33}}`, "monitoring.websites.top_lists_active_cap"}, // above the default of max_tracked
		{`{"websites": {"max_size": -1048576}}`, "monitoring.websites.max_size"},
		{`{"websites": {"max_size": 68720525312}}`, "monitoring.websites.max_size"},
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
	if keys := now.ChangedKeys(parse(t, `{"enabled": true, "host": true, "keep": {"minute": "48h"}, "requests": {"enabled": true}, "websites": {"top_lists": "full"}}`)); keys != nil {
		t.Errorf("the defaults written out change %v", keys)
	}
	all := now.ChangedKeys(parse(t, `{"enabled": false, "host": false, "mounts": ["/"], "interfaces": ["eth0"], "keep": {"ten_seconds": "1h", "minute": "24h", "ten_minutes": "2d"},
		"requests": {"enabled": false, "keep": "1h", "max_size": 16777216}, "websites": {"max_tracked": 1, "top_lists": "off", "top_lists_active_cap": 1, "max_size": 1048576}}`))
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
