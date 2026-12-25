// Package host_sampler measures the server: CPU, memory, disks, network, and what the process
// itself uses. It knows nothing of requests, buckets and other modules.
package host_sampler

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"golang.org/x/sys/unix"
)

// HostSampler reads /proc and /sys every 10 s (FEAT-11). An area that cannot be read is
// null and has an UnavailableArea, the others go on. Paths are relative to Root, so tests
// run against a tree of their own.
type HostSampler struct {
	// dependencies
	cfg HostSamplerConfig

	// instantiated
	hostOS func() *HostOS

	// state
	previous       previousReading
	runtimeMetrics []metrics.Sample
	// statfs is replaced in tests.
	statfs func(string) (fsStat, error)
	// rootOn: block mounts found to be the file system under an overlay root,
	// each with the number of samples in a row that spoke against it.
	rootOn map[rootPair]int
}

type HostSamplerConfig struct {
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
	// OperatingSystem knows the system from the server itself (nil: uname only).
	OperatingSystem monitoring.OperatingSystemSource
}

// SamplerBudget is the budget of one sample (spec: at most 50 ms CPU).
const SamplerBudget = 50 * time.Millisecond

type cpuTimes struct{ user, nice, system, idle, iowait, irq, softirq, steal float64 }

func (c cpuTimes) total() float64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

type ifCounters struct{ rxB, rxP, rxE, rxD, txB, txP, txE, txD float64 }

type diskCounters struct{ rdSect, wrSect, reads, writes, ioMS float64 }

// previousReading keeps the counters of the last sample for rates.
type previousReading struct {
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

// HostObjectSample is one mount, device or interface of a sample.
type HostObjectSample struct {
	Object, Kind string
	gauges       map[string]float64
	counters     map[string]float64
}

// HostSample is one host sample. The caller may add gauges and counters of its own, and
// fills Snapshot.Schild.
type HostSample struct {
	At       time.Time
	Snapshot ServerSnapshot
	Now      cm.ServerNow
	Gauges   map[string]float64
	Counters map[string]float64 // delta over the interval
	Objects  []HostObjectSample
	Took     time.Duration
	// SwapIn in bytes per second (-1 unknown), for the swap_active hint.
	SwapIn float64
}

func NewHostSampler(cfg HostSamplerConfig) *HostSampler {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.OperatingSystem == nil {
		cfg.OperatingSystem = monitoring.UnknownOperatingSystem.OperatingSystemSource()
	}
	s := &HostSampler{cfg: cfg, hostOS: hostOS(cfg.OperatingSystem), statfs: statfs, rootOn: map[rootPair]int{}}
	s.runtimeMetrics = []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/sched/goroutines:goroutines"}, {Name: "/gc/pauses:seconds"}}
	return s
}

func (s *HostSampler) path(p string) string { return filepath.Join(s.cfg.Root, p) }

func (s *HostSampler) read(p string) ([]byte, error) {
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

func parseFloatOrZero(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func ptr[T any](v T) *T { return &v }

// Take reads one sample at now. The rates in it are those since the last call, so the calls
// come one after the other.
func (s *HostSampler) Take(now time.Time) *HostSample {
	t0 := time.Now()
	out := &HostSample{At: now, Gauges: map[string]float64{}, Counters: map[string]float64{}, SwapIn: -1}
	snap := &out.Snapshot
	snap.GeneratedAt = timestamp(now)
	snap.SampledAt = ptr(timestamp(now))
	snap.IntervalS = cm.SampleInterval
	snap.Mounts = []MountSnapshot{}
	snap.Interfaces = []InterfaceSnapshot{}
	snap.Unavailable = []UnavailableArea{}
	snap.Schild = SchildInternals{EventQueueCapacity: 1, EvalSlotsMax: 1}
	dt := 0.0
	if s.previous.ok {
		dt = now.Sub(s.previous.at).Seconds()
	}
	unav := func(area, reason string) { snap.Unavailable = append(snap.Unavailable, UnavailableArea{area, reason}) }
	host := s.cfg.Linux && s.cfg.Host
	scope := "process"
	if host {
		scope = "host"
	}
	snap.Environment = EnvironmentSnapshot{OSFamily: "other", Cgroup: "none", NetNamespace: "unknown"}
	if s.cfg.Linux {
		snap.Environment.OSFamily = "linux"
		s.environment(&snap.Environment)
	}
	reason := "not_linux"
	if s.cfg.Linux {
		reason = "host_off"
	}
	nowS := &out.Now
	nowS.SampledAt = timestamp(now)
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
				u := int64(parseFloatOrZero(f[0]))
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
	s.previous.at = now
	s.previous.ok = true
	out.Took = time.Since(t0)
	return out
}

func (s *HostSampler) os(snap *ServerSnapshot, unav func(string, string)) {
	if o := s.hostOS(); o != nil {
		snap.OS = o
		return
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
