//go:build !release

package test

import (
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	clusterconfig "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/config"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

// The config version a node tells its group leaves out what differs from
// node to node by design, and nothing else.
func TestGroupConfigVersionLeavesOutWhatDiffersByDesign(t *testing.T) {
	apptest.Parallel(t)
	settings := func(gateway, cluster, others string) []byte {
		return []byte(`{` + gateway + `, "modules": {"cluster": {"enabled": true, ` + cluster + `}` + others + `}}`)
	}
	const members = `"peers": ["10.0.0.1:8790", "10.0.0.2:8790"]`
	one := settings(`"node_name": "web-1", "profile": "production"`, `"listen": "10.0.0.1:8790", `+members, "")
	v := clusterimpl.GroupConfigVersion(one, "rules")
	if len(v) != 64 {
		t.Fatalf("version %q", v)
	}
	for name, same := range map[string][]byte{
		"another node": settings(`"health_listen": "10.0.0.2:8789", "profile": "production", "node_name": "web-2"`,
			`"advertise": "10.0.0.2:8790", "listen": "0.0.0.0:8790", "peers": ["10.0.0.2:8790", "10.0.0.1:8790"]`, ""),
		"name_from_host and allow_public_listen": settings(`"profile": "production"`, `"name_from_host": true, "allow_public_listen": true, `+members, ""),
		"data_dir":                               settings(`"profile": "production", "data_dir": "/srv/schild"`, members, ""),
		// Management and APIs may be on one node only.
		"modules of one node": settings(`"profile": "production"`, members, `, "agentapi": {"enabled": false}, "integrationapi": {"enabled": true},
			"dashboard": {"listen": "127.0.0.1:1"}, "export": {}, "audit_log": {"keep_days": 9}, "servercheck": {}, "metrics": {"listen": "127.0.0.1:2"}`),
		"how a node reaches the application": settings(`"profile": "production"`, members, `, "bots": {"robots_upstream": "http://10.0.0.9"}`),
	} {
		if clusterimpl.GroupConfigVersion(same, "rules") != v {
			t.Errorf("%s: different config version", name)
		}
	}
	for name, other := range map[string][]byte{
		"another profile":       settings(`"profile": "test"`, members, ""),
		"another peers":         settings(`"profile": "production"`, `"peers": ["10.0.0.1:8790"]`, ""),
		"a setting of a module": settings(`"profile": "production"`, members, `, "waf": {"crs": {"state": "detect"}}`),
	} {
		if clusterimpl.GroupConfigVersion(other, "rules") == v {
			t.Errorf("%s: same config version", name)
		}
	}
	if clusterimpl.GroupConfigVersion(one, "other rules") == v {
		t.Error("other rules.d: same config version")
	}
}

func TestVitalsOfAnotherNodeAreBounded(t *testing.T) {
	apptest.Parallel(t)
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	f := func(v float64) *float64 { return &v }
	if clusterimpl.CleanVitals(nil, now) != nil || clusterimpl.CleanVitals(&group.GroupVitals{Service: "fine"}, now) != nil {
		t.Fatal("vitals without a known service state were kept")
	}
	got := clusterimpl.CleanVitals(&group.GroupVitals{At: "1999-01-01T00:00:00Z", Service: "draining", StartedAt: "2030-01-01T00:00:00Z", RequestsPerS: -4,
		StoppedShare: f(1.5), LatencyP95MS: f(-1), CPUUsage: f(0.4), MemoryUsedRatio: f(-0.1), DiskUsedRatio: f(1)}, now)
	if got == nil {
		t.Fatal("vitals dropped")
	}
	// The time is this node's, a start in the future is dropped, values outside their range are null.
	if got.At != now.UTC().Format("2006-01-02T15:04:05Z") || got.StartedAt != "" || got.RequestsPerS != 0 || got.StoppedShare != nil || got.LatencyP95MS != nil || got.MemoryUsedRatio != nil {
		t.Fatalf("out of range values kept: %+v", got)
	}
	if got.Service != "draining" || got.CPUUsage == nil || *got.CPUUsage != 0.4 || got.DiskUsedRatio == nil || *got.DiskUsedRatio != 1 {
		t.Fatalf("valid values lost: %+v", got)
	}
}

func TestGroupStatusShowsHowEveryGatewayIsDoing(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	// web-1 names itself at once and web-2 within the next word of web-2.
	a.H.WaitFor("web-1 shows the vitals of both gateways", func() bool {
		st := group_of_gateways.ClusterOf(a.H.Gateway).Status()
		n := 0
		for _, m := range st.Members {
			if m.Vitals != nil && m.Vitals.Service == "ready" && m.Vitals.StartedAt != "" {
				n++
			}
		}
		return n == 2
	})
	// Both run on one machine: the clocks agree, and the overview names nothing of the group.
	a.H.WaitFor("web-1 knows the clock of web-2", func() bool {
		for _, m := range group_of_gateways.ClusterOf(a.H.Gateway).Status().Members {
			if m.Name == b.Name && m.ClockSkewMS != nil {
				return *m.ClockSkewMS > -2000 && *m.ClockSkewMS < 2000
			}
		}
		return false
	})
	// (The two test nodes differ in their files, so a config drift is named rightly.)
	for _, code := range []string{"cluster_peers_unreachable", "cluster_clock_skew"} {
		if slices.Contains(group_of_gateways.ClusterOf(a.H.Gateway).Reasons(), code) {
			t.Errorf("overview of web-1 carries %s although the pair is in step", code)
		}
	}
	// A node that leaves traffic says so to the others.
	group_of_gateways.ClusterOf(b.H.Gateway).Leave()
	a.H.WaitFor("web-1 shows web-2 draining", func() bool {
		for _, m := range group_of_gateways.ClusterOf(a.H.Gateway).Status().Members {
			if m.Name == b.Name {
				return m.Vitals != nil && m.Vitals.Service == "draining"
			}
		}
		return false
	})
}

// With cluster.name_from_host a node takes its host name in the group, so
// the nodes differ in the dashboard although the same Caddyfile, with one
// node_name, lies on all of them; cluster.name wins, and without either
// node_name stays, also when a deployment gives every node its own.
func TestMemberNameOfANode(t *testing.T) {
	apptest.Parallel(t)
	for _, c := range []struct {
		name     string
		fromHost bool
		host     string
		want     string
	}{
		{"", true, "Web-3.example.net", "web-3"},
		{"", true, "not a name", "schild-1"},
		{"", true, "", "schild-1"},
		{"", false, "web-3", "schild-1"},
		{"gw-a", false, "web-3", "gw-a"},
	} {
		settings := clusterconfig.ClusterConfig{Name: c.name, NameFromHost: c.fromHost}
		if got := settings.MemberName("schild-1", c.host); got != c.want {
			t.Errorf("MemberName(name %q, from host %v, host %q) = %q, want %q", c.name, c.fromHost, c.host, got, c.want)
		}
	}
}
