package monitoring

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// sampler.go: the sample loop — types, lifecycle, and per-sample state
// handoff. The area readers live beside it: sampler_host.go (CPU, load,
// memory, disks, mounts), sampler_net.go (environment, network, TCP,
// conntrack, cgroup v2) and sampler_proc.go (process internals). OS
// identity and fsStat wrap syscalls and stay with the sample loop.
//
// The host sampler reads /proc and /sys every 10 s (spec FEAT-11 server monitoring).
// Every area that cannot be read is null with an Unavailable entry; a
// failing read never stops the sampler. Paths are relative to Root so tests
// run against fixture trees.

// SamplerConfig configures the host sampler.
type SamplerConfig struct {
	// Root of /proc and /sys ("/" in production).
	Root string
	// Linux: /proc is there (runtime.GOOS == "linux" unless a test sets it).
	Linux bool
	// Host: monitoring.host (false: only the process is sampled).
	Host       bool
	Mounts     []string
	Interfaces []string
	// StoragePath is always shown as a mount (the file system of schild.db).
	StoragePath string
	Started     time.Time
	Version     string
	// OS returns the latest local FEAT-16 host report's OS (nil: uname only).
	OS func() *HostOS
}

// Budget of one sample (spec: at most 50 ms CPU).
const samplerBudget = 50 * time.Millisecond

type cpuTimes struct{ user, nice, system, idle, iowait, irq, softirq, steal float64 }

func (c cpuTimes) total() float64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

type ifCounters struct{ rxB, rxP, rxE, rxD, txB, txP, txE, txD float64 }
type diskCounters struct{ rdSect, wrSect, reads, writes, ioMS float64 }

// prev keeps the counters of the last sample for rates.
type prev struct {
	at      time.Time
	cpu     cpuTimes
	cores   []cpuTimes
	ifs     map[string]ifCounters
	disks   map[string]diskCounters
	pswpin  float64
	oomHist []oomPoint
	drops   float64
	retrans float64
	procCPU float64
	// tcpNsPerSocket: smoothed cost of the last /proc/net/tcp scans.
	tcpNsPerSocket float64
	cgUsage        float64
	cgThrot        float64
	cgPeriod       float64
	ok             bool
}

type oomPoint struct {
	at time.Time
	n  float64
}

// objectSample is one mount, device or interface of a sample.
type objectSample struct {
	object, kind string
	gauges       map[string]float64
	counters     map[string]float64
}

// sample is one host sample.
type sample struct {
	at       time.Time
	snap     ServerSnapshot
	now      cm.ServerNow
	gauges   map[string]float64
	counters map[string]float64 // delta over the interval
	objects  []objectSample
	took     time.Duration
	// swapIn in bytes per second (-1 unknown), for the swap_active hint.
	swapIn float64
}

type sampler struct {
	cfg  SamplerConfig
	p    prev
	mets []metrics.Sample
	// statfs is replaced in tests.
	statfs func(string) (fsStat, error)
	// rootOn: block mounts found to be the file system under an overlay root,
	// each with the number of samples in a row that spoke against it.
	rootOn map[rootPair]int
}

func newSampler(cfg SamplerConfig) *sampler {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	s := &sampler{cfg: cfg, statfs: statfs, rootOn: map[rootPair]int{}}
	s.mets = []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/sched/goroutines:goroutines"}, {Name: "/gc/pauses:seconds"}}
	return s
}

func (s *sampler) path(p string) string { return filepath.Join(s.cfg.Root, p) }

func (s *sampler) read(p string) ([]byte, error) {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func reasonOf(err error) string {
	if os.IsPermission(err) {
		return "no_permission"
	}
	return "not_present"
}

func f64(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func ptr[T any](v T) *T { return &v }

// take reads one sample at now; internals are filled by the caller.
func (s *sampler) take(now time.Time) *sample {
	t0 := time.Now()
	out := &sample{at: now, gauges: map[string]float64{}, counters: map[string]float64{}, swapIn: -1}
	snap := &out.snap
	snap.GeneratedAt = ts(now)
	snap.SampledAt = ptr(ts(now))
	snap.IntervalS = cm.SampleInterval
	snap.Mounts = []MountSnapshot{}
	snap.Interfaces = []InterfaceSnapshot{}
	snap.Unavailable = []Unavailable{}
	snap.Schild = SchildInternals{EventQueueCapacity: 1, EvalSlotsMax: 1}
	dt := 0.0
	if s.p.ok {
		dt = now.Sub(s.p.at).Seconds()
	}
	unav := func(area, reason string) { snap.Unavailable = append(snap.Unavailable, Unavailable{area, reason}) }
	host := s.cfg.Linux && s.cfg.Host
	scope := "process"
	if host {
		scope = "host"
	}
	snap.Environment = Environment{OSFamily: "other", Cgroup: "none", NetNamespace: "unknown"}
	if s.cfg.Linux {
		snap.Environment.OSFamily = "linux"
		s.environment(&snap.Environment)
	}
	reason := "not_linux"
	if s.cfg.Linux {
		reason = "host_off"
	}
	nowS := &out.now
	nowS.SampledAt = ts(now)
	nowS.Scope = scope
	if host {
		s.cpu(out, dt, unav)
		s.memory(out, now, unav)
		s.mounts(out, dt, unav)
		s.network(out, dt, unav)
		s.tcp(out, dt, unav)
		s.conntrackFiles(out, unav)
		s.container(out, dt)
		if b, err := s.read("proc/uptime"); err == nil {
			if f := strings.Fields(string(b)); len(f) > 0 {
				u := int64(f64(f[0]))
				snap.UptimeS = &u
				nowS.UptimeS = &u
			}
		}
	} else {
		for _, a := range []string{"cpu", "memory", "load", "mounts", "disk_io", "interfaces", "tcp", "conntrack", "files"} {
			unav(a, reason)
		}
		if !s.cfg.Linux {
			unav("container", "not_linux")
		}
	}
	s.process(out, dt)
	s.os(snap, unav)
	s.p.at = now
	s.p.ok = true
	out.took = time.Since(t0)
	return out
}

// ---------------------------------------------------------------- OS

func (s *sampler) os(snap *ServerSnapshot, unav func(string, string)) {
	if s.cfg.OS != nil {
		if o := s.cfg.OS(); o != nil {
			snap.OS = o
			return
		}
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		unav("os", "not_present")
		return
	}
	name := unix.ByteSliceToString(u.Sysname[:])
	// In a container os-release names the image ("Distroless"), not the server: the kernel's name stays.
	if s.cfg.Linux && !snap.Environment.Container {
		if b, err := s.read("etc/os-release"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
					name = strings.Trim(v, `"`)
				}
			}
		}
	}
	snap.OS = &HostOS{Source: "uname", Name: trimTo(name, 128), Kernel: trimTo(unix.ByteSliceToString(u.Release[:]), 64), Arch: trimTo(runtime.GOARCH, 16)}
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
