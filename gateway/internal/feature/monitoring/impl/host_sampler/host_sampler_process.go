package host_sampler

import (
	"bytes"
	"os"
	"runtime"
	"runtime/metrics"
	"strings"

	"golang.org/x/sys/unix"
)

func (s *HostSampler) process(out *HostSample, dt float64) {
	p := &out.Snapshot.Process
	p.StartedAt = timestamp(s.cfg.Started)
	p.Version = trimTo(s.cfg.Version, 64)
	metrics.Read(s.runtimeMetrics)
	if v := s.runtimeMetrics[0].Value; v.Kind() == metrics.KindUint64 {
		p.HeapBytes = int64(v.Uint64())
	}
	if v := s.runtimeMetrics[1].Value; v.Kind() == metrics.KindUint64 {
		p.Goroutines = int64(v.Uint64())
	}
	if v := s.runtimeMetrics[2].Value; v.Kind() == metrics.KindFloat64Histogram {
		p.GCPauseP99MS = histQuantile(v.Float64Histogram(), 0.99) * 1000
	}
	cores := float64(runtime.NumCPU())
	var cpuSec float64
	if s.cfg.Linux {
		if b, err := s.read("proc/self/stat"); err == nil {
			if i := bytes.LastIndexByte(b, ')'); i > 0 {
				f := strings.Fields(string(b[i+2:]))
				if len(f) > 21 {
					cpuSec = (parseFloatOrZero(f[11]) + parseFloatOrZero(f[12])) / 100
					p.Threads = int64(parseFloatOrZero(f[17]))
					p.RSSBytes = int64(parseFloatOrZero(f[21])) * int64(os.Getpagesize())
				}
			}
		}
		if es, err := os.ReadDir(s.path("proc/self/fd")); err == nil {
			p.OpenFiles = int64(len(es))
		}
	} else {
		var ru unix.Rusage
		if unix.Getrusage(unix.RUSAGE_SELF, &ru) == nil {
			cpuSec = float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
			p.RSSBytes = int64(ru.Maxrss) // bytes on macOS
		}
		p.Threads = int64(runtime.GOMAXPROCS(0))
	}
	var rl unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &rl) == nil {
		p.OpenFilesLimit = int64(rl.Cur)
	}
	if s.previous.ok && dt > 0 && s.previous.procCPU > 0 {
		p.CPUUsage = ratio((cpuSec-s.previous.procCPU)/dt, cores)
	}
	s.previous.procCPU = cpuSec
	out.Gauges["process.cpu_usage"] = p.CPUUsage
	out.Gauges["process.rss"] = float64(p.RSSBytes)
	out.Gauges["process.heap"] = float64(p.HeapBytes)
	out.Gauges["process.goroutines"] = float64(p.Goroutines)
	out.Gauges["process.gc_pause_p99"] = p.GCPauseP99MS
	out.Gauges["process.open_files"] = float64(p.OpenFiles)
	if !s.cfg.Linux || !s.cfg.Host {
		out.Now.CPUUsage = ptr(p.CPUUsage)
	}
}
