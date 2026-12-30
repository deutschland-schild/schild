package host_sampler

import (
	"os"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"golang.org/x/sys/unix"
)

func parseCPU(f []string) cpuTimes {
	g := func(i int) float64 {
		if i < len(f) {
			return parseFloatOrZero(f[i])
		}
		return 0
	}
	return cpuTimes{g(1), g(2), g(3), g(4), g(5), g(6), g(7), g(8)}
}

func ratio(a, b float64) float64 {
	if b <= 0 {
		return 0
	}
	return clamp01(a / b)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func (s *HostSampler) cpu(out *HostSample, dt float64, unav func(string, string)) {
	b, err := s.read("proc/stat")
	if err != nil {
		unav("cpu", reasonOf(err))
		return
	}
	var total cpuTimes
	var cores []cpuTimes
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		if f[0] == "cpu" {
			total = parseCPU(f)
		} else if strings.HasPrefix(f[0], "cpu") {
			cores = append(cores, parseCPU(f))
		}
	}
	n := len(cores)
	if n == 0 {
		n = 1
	}
	snapScope := "host"
	if out.Snapshot.Environment.LXCFS {
		snapScope = "container"
	}
	c := &CPUSnapshot{Scope: snapScope, Cores: n}
	if s.previous.ok && s.previous.cpu.total() > 0 {
		p := s.previous.cpu
		d := total.total() - p.total()
		idle := (total.idle - p.idle) + (total.iowait - p.iowait)
		c.Usage = ratio(d-idle, d)
		c.User = ratio(total.user+total.nice-p.user-p.nice, d)
		c.System = ratio(total.system+total.irq+total.softirq-p.system-p.irq-p.softirq, d)
		c.IOWait = ratio(total.iowait-p.iowait, d)
		c.Steal = ratio(total.steal-p.steal, d)
		if len(s.previous.cores) == len(cores) {
			c.PerCore = make([]float64, len(cores))
			for i, x := range cores {
				q := s.previous.cores[i]
				dd := x.total() - q.total()
				c.PerCore[i] = ratio(dd-((x.idle-q.idle)+(x.iowait-q.iowait)), dd)
			}
		}
		out.Gauges["server.cpu_usage"] = c.Usage
		out.Gauges["server.cpu_iowait"] = c.IOWait
		out.Gauges["server.cpu_steal"] = c.Steal
		out.Now.CPUUsage = ptr(c.Usage)
	}
	s.previous.cpu, s.previous.cores = total, cores
	out.Now.Cores = ptr(n)
	if lb, err := s.read("proc/loadavg"); err == nil {
		if f := strings.Fields(string(lb)); len(f) >= 3 {
			c.Load1, c.Load5, c.Load15 = ptr(parseFloatOrZero(f[0])), ptr(parseFloatOrZero(f[1])), ptr(parseFloatOrZero(f[2]))
			out.Gauges["server.load1"], out.Gauges["server.load5"], out.Gauges["server.load15"] = *c.Load1, *c.Load5, *c.Load15
			out.Now.Load1 = c.Load1
		}
	} else {
		unav("load", reasonOf(err))
	}
	out.Snapshot.CPU = c
	_ = dt
}

func (s *HostSampler) memory(out *HostSample, now time.Time, unav func(string, string)) {
	b, err := s.read("proc/meminfo")
	if err != nil {
		unav("memory", reasonOf(err))
		return
	}
	kv := map[string]int64{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseInt(f[0], 10, 64)
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		kv[k] = n
	}
	total := kv["MemTotal"]
	avail, ok := kv["MemAvailable"]
	if !ok {
		avail = kv["MemFree"] + kv["Cached"] + kv["Buffers"]
	}
	scope := "host"
	if out.Snapshot.Environment.LXCFS {
		scope = "container"
	}
	m := &MemorySnapshot{Scope: scope, TotalBytes: total, AvailableBytes: avail, UsedBytes: total - avail, CachedBytes: kv["Cached"],
		SwapTotalBytes: kv["SwapTotal"], SwapUsedBytes: kv["SwapTotal"] - kv["SwapFree"]}
	if vb, err := s.read("proc/vmstat"); err == nil {
		for _, l := range strings.Split(string(vb), "\n") {
			if v, ok := strings.CutPrefix(l, "pswpin "); ok {
				n := parseFloatOrZero(v)
				if s.previous.ok && s.previous.pswpin > 0 {
					if dt := now.Sub(s.previous.at).Seconds(); dt > 0 {
						out.SwapIn = nonNeg(n-s.previous.pswpin) * float64(os.Getpagesize()) / dt
					}
				}
				s.previous.pswpin = n
			}
			if strings.HasPrefix(l, "oom_kill ") {
				n := parseFloatOrZero(strings.TrimPrefix(l, "oom_kill "))
				s.previous.oomHist = append(s.previous.oomHist, oomPoint{now, n})
				for len(s.previous.oomHist) > 1 && now.Sub(s.previous.oomHist[0].at) > 24*time.Hour {
					s.previous.oomHist = s.previous.oomHist[1:]
				}
				k := int64(n - s.previous.oomHist[0].n)
				m.OOMKills24h = &k
			}
		}
	}
	out.Snapshot.Memory = m
	out.Gauges["server.memory_used"] = float64(m.UsedBytes)
	out.Gauges["server.memory_available"] = float64(m.AvailableBytes)
	out.Gauges["server.swap_used"] = float64(m.SwapUsedBytes)
	out.Now.MemoryUsedRatio = ptr(ratio(float64(m.UsedBytes), float64(total)))
	out.Now.MemoryAvailableBytes = ptr(avail)
	out.Now.SwapUsedBytes = ptr(m.SwapUsedBytes)
}

var blockFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "vfat": true}

type mountInfo struct{ point, device, fs, major string }

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

func (s *HostSampler) mountList() ([]mountInfo, error) {
	b, err := s.read("proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	var all []mountInfo
	for _, l := range strings.Split(string(b), "\n") {
		pre, post, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		f := strings.Fields(pre)
		g := strings.Fields(post)
		if len(f) < 5 || len(g) < 2 {
			continue
		}
		all = append(all, mountInfo{point: unescapeMount(f[4]), device: g[1], fs: g[0], major: f[2]})
	}
	return all, nil
}

// chosenMounts: monitoring.mounts, else one block file system per device
// (max 16), plus the storage path's file system.
func (s *HostSampler) chosenMounts(all []mountInfo) []mountInfo {
	var out []mountInfo
	seen := map[string]bool{}
	if len(s.cfg.Mounts) > 0 {
		for _, want := range s.cfg.Mounts {
			for _, m := range all {
				if m.point == want {
					out = append(out, m)
					break
				}
			}
		}
		return out
	}
	for _, m := range all {
		if !blockFS[m.fs] && m.point != "/" || seen[m.major] {
			continue
		}
		if !blockFS[m.fs] && !strings.HasPrefix(m.device, "/dev/") && m.fs != "overlay" {
			continue
		}
		seen[m.major] = true
		out = append(out, m)
		if len(out) == 16 {
			break
		}
	}
	if sp := s.cfg.StoragePath; sp != "" && len(out) < 16 {
		best := mountInfo{}
		for _, m := range all {
			if (strings.HasPrefix(sp, m.point) || m.point == "/") && len(m.point) > len(best.point) {
				best = m
			}
		}
		if best.point != "" && !seen[best.major] {
			out = append(out, best)
		}
	}
	return out
}

// rootPair names an overlay root and a block mount by their device numbers.
type rootPair struct{ root, mount string }

const (
	// overlayTries: how often a sample compares when the file system changed
	// between its two calls.
	overlayTries = 3
	// overlayApart: free bytes further apart than this are not explained by
	// writes between two calls (measured on one machine with six writers: at
	// most 16 MiB).
	overlayApart = 256 << 20
	// overlayApartFor: samples in a row that have to be apart before an
	// answer is taken back.
	overlayApartFor = 3
)

// foldOverlayRoot: in a container "/" is an overlay with a device number of
// its own, but its statfs is that of the file system it lies on. A volume on
// the same disk is then the same disk once more, so it is left out and the
// root takes its device (the overlay has none, and with it no disk I/O).
// Mounts named in monitoring.mounts stay as they are.
func (s *HostSampler) foldOverlayRoot(in []mountInfo) []mountInfo {
	root := -1
	for i, m := range in {
		if m.point == "/" && m.fs == "overlay" {
			root = i
		}
	}
	if root < 0 || len(s.cfg.Mounts) > 0 {
		return in
	}
	var out []mountInfo
	device := ""
	for i, m := range in {
		if i != root && blockFS[m.fs] && s.sameFS(in[root], m) {
			if device == "" {
				device = m.device
			}
			continue
		}
		out = append(out, m)
	}
	if device != "" {
		for i := range out {
			if out[i].point == "/" {
				out[i].device = device
			}
		}
	}
	return out
}

// sameFS: both mounts report the same sizes and the same free blocks and
// inodes, to the last one. The answer yes is kept, so that a file system
// under heavy writes does not come and go between samples, and is taken back
// when the two drift apart: a disk taken for another one would never show.
// The fsid does not tell: overlayfs has its own since Linux 6.6.
func (s *HostSampler) sameFS(root, m mountInfo) bool {
	k := rootPair{root.major, m.major}
	against, kept := s.rootOn[k]
	apart := true
	for range overlayTries {
		a, err := s.statfs(s.path(root.point))
		if err != nil {
			return kept
		}
		b, err := s.statfs(s.path(m.point))
		if err != nil {
			return kept
		}
		if a == b {
			s.rootOn[k] = 0
			return true
		}
		if !a.apart(b) {
			apart = false
		}
	}
	switch {
	case !kept:
		return false
	case !apart:
		s.rootOn[k] = 0
	case against+1 < overlayApartFor:
		s.rootOn[k] = against + 1
	default:
		delete(s.rootOn, k)
		return false
	}
	return true
}

type fsStat struct{ blocks, bfree, bavail, bsize, files, ffree int64 }

func statfs(p string) (fsStat, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return fsStat{}, err
	}
	return fsStat{int64(st.Blocks), int64(st.Bfree), int64(st.Bavail), int64(st.Bsize), int64(st.Files), int64(st.Ffree)}, nil //nolint:unconvert // field types differ per OS
}

// apart: the two differ by more than writes between two calls explain.
func (a fsStat) apart(b fsStat) bool {
	if a.blocks != b.blocks || a.bsize != b.bsize {
		return true
	}
	d := (a.bfree - b.bfree) * a.bsize
	return d > overlayApart || d < -overlayApart
}

func (s *HostSampler) mounts(out *HostSample, dt float64, unav func(string, string)) {
	all, err := s.mountList()
	if err != nil {
		unav("mounts", reasonOf(err))
		return
	}
	stats := s.diskstats(dt, unav)
	var fullest *cm.DiskNow
	for _, m := range s.foldOverlayRoot(s.chosenMounts(all)) {
		st, err := s.statfs(s.path(m.point))
		if err != nil {
			continue
		}
		size := st.blocks * st.bsize
		avail := st.bavail * st.bsize
		used := size - st.bfree*st.bsize
		ms := MountSnapshot{Mount: m.point, FSType: sanitizeFS(m.fs), SizeBytes: size, UsedBytes: used, AvailBytes: avail}
		if used+avail > 0 {
			ms.UsedRatio = clamp01(float64(used) / float64(used+avail))
		}
		if st.files > 0 {
			ms.InodesTotal = st.files
			ms.InodesUsed = st.files - st.ffree
		}
		dev := strings.TrimPrefix(m.device, "/dev/")
		if ValidObject(dev) {
			ms.Device = dev
		}
		if d, ok := stats[dev]; ok && dt > 0 {
			ms.ReadBytesPerS, ms.WriteBytesPerS = ptr(d.rdSect*512/dt), ptr(d.wrSect*512/dt)
			ms.ReadsPerS, ms.WritesPerS, ms.Busy = ptr(d.reads/dt), ptr(d.writes/dt), ptr(clamp01(d.ioMS/1000/dt))
			out.Objects = append(out.Objects, HostObjectSample{Object: dev, Kind: "device",
				gauges:   map[string]float64{"server.disk_busy": *ms.Busy},
				counters: map[string]float64{"server.disk_read_bytes": d.rdSect * 512, "server.disk_write_bytes": d.wrSect * 512}})
		}
		if !ValidObject(m.point) {
			continue
		}
		out.Snapshot.Mounts = append(out.Snapshot.Mounts, ms)
		inodeRatio := 0.0
		if ms.InodesTotal > 0 {
			inodeRatio = float64(ms.InodesUsed) / float64(ms.InodesTotal)
		}
		out.Objects = append(out.Objects, HostObjectSample{Object: m.point, Kind: "mount", gauges: map[string]float64{
			"server.disk_used": float64(used), "server.disk_used_ratio": ms.UsedRatio, "server.disk_inodes_used_ratio": inodeRatio}})
		r := max(ms.UsedRatio, inodeRatio)
		if fullest == nil || r > fullest.UsedRatio {
			fullest = &cm.DiskNow{Mount: m.point, UsedRatio: r}
		}
	}
	out.Now.Disk = fullest
}

func sanitizeFS(s string) string {
	b := []byte(strings.ToLower(s))
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	if len(b) > 32 {
		b = b[:32]
	}
	if len(b) == 0 {
		return "unknown"
	}
	return string(b)
}

// ValidObject: the MetricObject pattern.
func ValidObject(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.:@/-", c) >= 0) {
			return false
		}
	}
	return true
}

// diskstats returns the deltas per device since the last sample.
func (s *HostSampler) diskstats(dt float64, unav func(string, string)) map[string]diskCounters {
	b, err := s.read("proc/diskstats")
	if err != nil {
		unav("disk_io", reasonOf(err))
		return nil
	}
	cur := map[string]diskCounters{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 13 {
			continue
		}
		cur[f[2]] = diskCounters{reads: parseFloatOrZero(f[3]), rdSect: parseFloatOrZero(f[5]), writes: parseFloatOrZero(f[7]), wrSect: parseFloatOrZero(f[9]), ioMS: parseFloatOrZero(f[12])}
	}
	delta := map[string]diskCounters{}
	if s.previous.disks != nil && dt > 0 {
		for k, c := range cur {
			if p, ok := s.previous.disks[k]; ok {
				delta[k] = diskCounters{rdSect: nonNeg(c.rdSect - p.rdSect), wrSect: nonNeg(c.wrSect - p.wrSect), reads: nonNeg(c.reads - p.reads), writes: nonNeg(c.writes - p.writes), ioMS: nonNeg(c.ioMS - p.ioMS)}
			}
		}
	}
	s.previous.disks = cur
	return delta
}

func nonNeg(v float64) float64 {
	if v < 0 {
		return 0
	}
	return v
}

func histQuantile(h *metrics.Float64Histogram, q float64) float64 {
	var total uint64
	for _, c := range h.Counts {
		total += c
	}
	if total == 0 {
		return 0
	}
	target := uint64(q * float64(total))
	var cum uint64
	for i, c := range h.Counts {
		cum += c
		if cum >= target {
			b := h.Buckets[i+1]
			if b > 1e9 {
				b = h.Buckets[i]
			}
			return b
		}
	}
	return 0
}
