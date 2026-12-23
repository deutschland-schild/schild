//go:build !release

package core_test

import (
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
)

// The config version a node tells its group leaves out what differs from
// node to node by design, and nothing else.
func TestGroupConfigVersionLeavesOutWhatDiffersByDesign(t *testing.T) {
	core.Parallel(t)
	one := "node_name: web-1\nmode: autoblock\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n"
	two := "cluster:\n  peers: [\"10.0.0.2:8790\", \"10.0.0.1:8790\"]\n  advertise: \"10.0.0.2:8790\"\n  enabled: true\n  listen: \"0.0.0.0:8790\"\nmode: autoblock\nnode_name: web-2\nlisten: {dashboard: \"10.0.0.2:8443\", metrics: \"10.0.0.2:9090\", health: \"10.0.0.2:8789\"}\n"
	v := clusterimpl.GroupConfigVersion([]byte(one), "rules")
	if len(v) != 64 {
		t.Fatalf("version %q", v)
	}
	if got := clusterimpl.GroupConfigVersion([]byte(two), "rules"); got != v {
		t.Error("two nodes of one deployment (other name, listen, advertise, dashboard, metrics and health listeners, order of keys and peers) have different config versions")
	}
	// listen.health is bound to the private address of each server.
	h1 := "mode: autoblock\nlisten: {health: \"10.0.0.1:8789\"}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n"
	h2 := "mode: autoblock\nlisten: {health: \"10.0.0.2:8789\"}\ncluster:\n  enabled: true\n  listen: \"10.0.0.2:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n"
	if clusterimpl.GroupConfigVersion([]byte(h1), "rules") != clusterimpl.GroupConfigVersion([]byte(h2), "rules") {
		t.Error("two nodes that differ in listen.health and cluster.listen only have different config versions")
	}
	if clusterimpl.GroupConfigVersion([]byte(h1), "rules") != v {
		t.Error("a node with listen.health and one without have different config versions")
	}
	// Management, API, host_check and host-specific storage/monitoring/cluster
	// settings may legitimately differ between nodes (for example, dashboard or
	// APIs enabled on one node only, or different mount/interface lists).
	for name, same := range map[string]string{
		"dashboard enabled on one node":                     "mode: autoblock\ndashboard: {enabled: true, allowed_hosts: [\"admin.example\"], session_ttl_minutes: 60}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"dashboard disabled on one node":                    "mode: autoblock\ndashboard: {enabled: false}\ncluster:\n  enabled: true\n  listen: \"10.0.0.2:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"agent_api and integration_api enabled on one node": "mode: autoblock\nagent_api: {enabled: true, listen: \"10.0.0.1:8788\"}\nintegration_api: {enabled: true, listen: \"10.0.0.1:8791\", allowed_hosts: [\"api.example\"]}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"host_check on one node":                            "mode: autoblock\nhost_check: {report_dir: \"/var/lib/schild/host-check\", agents: {enabled: true, listen: \"10.0.0.1:8792\"}}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"cluster name_from_host and allow_public_listen":    "mode: autoblock\ncluster:\n  enabled: true\n  name_from_host: true\n  allow_public_listen: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"storage.path and monitoring mounts/interfaces":     "mode: autoblock\nstorage: {path: \"/srv/schild\"}\nmonitoring: {mounts: [\"/\", \"/srv\"], interfaces: [\"eth0\"]}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
	} {
		if clusterimpl.GroupConfigVersion([]byte(same), "rules") != v {
			t.Errorf("%s: different config version", name)
		}
	}
	for name, other := range map[string]string{
		"another mode":            "node_name: web-1\nmode: observe\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"another peers":           "node_name: web-1\nmode: autoblock\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\"]\n",
		"another proxy listener":  "node_name: web-1\nmode: autoblock\nlisten: {proxy: \":8081\"}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"another monitoring keep": "node_name: web-1\nmode: autoblock\nmonitoring: {mounts: [\"/\"], keep: {ten_seconds_hours: 12}}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
		"another rule state":      "node_name: web-1\nmode: autoblock\nrules: {crs: {state: detect}}\ncluster:\n  enabled: true\n  listen: \"10.0.0.1:8790\"\n  peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]\n",
	} {
		if clusterimpl.GroupConfigVersion([]byte(other), "rules") == v {
			t.Errorf("%s: same config version", name)
		}
	}
	if clusterimpl.GroupConfigVersion([]byte(one), "other rules") == v {
		t.Error("other rules.d: same config version")
	}
	// A file that does not parse still has a version, and not the one of
	// another file.
	if a, b := clusterimpl.GroupConfigVersion([]byte("a: [1"), ""), clusterimpl.GroupConfigVersion([]byte("a: [2"), ""); a == b || len(a) != 64 {
		t.Errorf("unparsable files: %q %q", a, b)
	}
}

func TestVitalsOfAnotherNodeAreBounded(t *testing.T) {
	core.Parallel(t)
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
	core.Parallel(t)
	a, b := pair(t)
	// web-1 names itself at once and web-2 within the next word of web-2.
	a.h.WaitFor("web-1 shows the vitals of both gateways", func() bool {
		st := a.h.Gateway.Group().Status()
		n := 0
		for _, m := range st.Members {
			if m.Vitals != nil && m.Vitals.Service == "ready" && m.Vitals.StartedAt != "" {
				n++
			}
		}
		return n == 2
	})
	// Both run on one machine: the clocks agree, and the overview names nothing of the group.
	a.h.WaitFor("web-1 knows the clock of web-2", func() bool {
		for _, m := range a.h.Gateway.Group().Status().Members {
			if m.Name == b.name && m.ClockSkewMS != nil {
				return *m.ClockSkewMS > -2000 && *m.ClockSkewMS < 2000
			}
		}
		return false
	})
	// (The two test nodes differ in their files, so a config drift is named rightly.)
	for _, code := range []string{"cluster_peers_unreachable", "cluster_clock_skew"} {
		if slices.Contains(a.h.Gateway.Group().Reasons(), code) {
			t.Errorf("overview of web-1 carries %s although the pair is in step", code)
		}
	}
	// A node that leaves traffic says so to the others.
	b.h.Gateway.Group().Leave()
	a.h.WaitFor("web-1 shows web-2 draining", func() bool {
		for _, m := range a.h.Gateway.Group().Status().Members {
			if m.Name == b.name {
				return m.Vitals != nil && m.Vitals.Service == "draining"
			}
		}
		return false
	})
}

// With cluster.name_from_host a node takes its host name in the group, so
// the nodes differ in the dashboard although the same schild.yaml, with one
// node_name, lies on all of them; cluster.name wins, and without either
// node_name stays, also when a deployment gives every node its own.
func TestMemberNameOfANode(t *testing.T) {
	core.Parallel(t)
	site := func(name string, fromHost bool) *config.Site {
		s := &config.Site{NodeName: "schild-1"}
		s.Cluster.Name, s.Cluster.NameFromHost = name, fromHost
		return s
	}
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
		if got := site(c.name, c.fromHost).MemberName(c.host); got != c.want {
			t.Errorf("MemberName(name %q, from host %v, host %q) = %q, want %q", c.name, c.fromHost, c.host, got, c.want)
		}
	}
}
