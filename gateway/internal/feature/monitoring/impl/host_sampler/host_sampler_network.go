package host_sampler

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *HostSampler) environment(e *EnvironmentSnapshot) {
	if _, err := os.Stat(s.path(".dockerenv")); err == nil {
		e.Container = true
	}
	if _, err := os.Stat(s.path("run/.containerenv")); err == nil {
		e.Container = true
	}
	if _, err := os.Stat(s.path("sys/fs/cgroup/cgroup.controllers")); err == nil {
		e.Cgroup = "v2"
	} else if _, err := os.Stat(s.path("sys/fs/cgroup/cpu")); err == nil {
		e.Cgroup = "v1"
	}
	if b, err := s.read("proc/self/cgroup"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			parts := strings.SplitN(l, ":", 3)
			if len(parts) == 3 && parts[2] != "/" && parts[2] != "" && (strings.Contains(parts[2], "docker") || strings.Contains(parts[2], "containerd") || strings.Contains(parts[2], "libpod") || strings.Contains(parts[2], "kubepods")) {
				e.Container = true
			}
		}
	}
	if b, err := s.read("proc/self/mountinfo"); err == nil && bytes.Contains(b, []byte("lxcfs")) && bytes.Contains(b, []byte("/proc/meminfo")) {
		e.LXCFS = true
	}
	if !e.Container {
		e.NetNamespace = "host"
		return
	}
	e.NetNamespace = s.netNamespace()
}

// tunnelStubs are the fallback devices the kernel creates in every network
// namespace once a tunnel module is loaded (gre0, sit0, ...); they say
// nothing about the namespace and are never shown.
var tunnelStubs = map[string]bool{"gre0": true, "gretap0": true, "erspan0": true, "ip_vti0": true, "ip6_vti0": true, "sit0": true,
	"ip6tnl0": true, "ip6gre0": true, "tunl0": true, "ip6erspan0": true}

func isTunnelStub(name string) bool { return tunnelStubs[name] }

// netNamespace tells whether schild in a container sees the host's network
// (network_mode host) or its own namespace. Container bridges or veth host
// ends mean host. Otherwise every remaining interface (without lo and the
// tunnel stubs) is checked in /sys/class/net: a veth, macvlan or ipvlan end
// inside a container links to a device elsewhere (iflink != ifindex), a
// physical or virtual NIC of the host links to itself. Without sysfs a
// single remaining interface means own; anything else is unknown (FEAT-11
// measurement finding 8: tunnel stubs were counted as host interfaces).
func (s *HostSampler) netNamespace() string {
	var rest []string
	for _, n := range s.ifNames() {
		if n == "lo" || isTunnelStub(n) {
			continue
		}
		if strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "br-") || strings.HasPrefix(n, "veth") || strings.HasPrefix(n, "cni") {
			return "host"
		}
		rest = append(rest, n)
	}
	if len(rest) == 0 {
		return "unknown"
	}
	linked, self, unknown := 0, 0, 0
	for _, n := range rest {
		if !ValidObject(n) || strings.Contains(n, "/") || n == "." || n == ".." {
			unknown++
			continue
		}
		idx, err1 := s.read("sys/class/net/" + n + "/ifindex")
		link, err2 := s.read("sys/class/net/" + n + "/iflink")
		if err1 != nil || err2 != nil {
			unknown++
			continue
		}
		if strings.TrimSpace(string(idx)) == strings.TrimSpace(string(link)) {
			self++
		} else {
			linked++
		}
	}
	switch {
	case self > 0:
		return "host"
	case linked > 0 && unknown == 0:
		return "own"
	case unknown == 1 && len(rest) == 1:
		return "own"
	}
	return "unknown"
}

var virtualIf = []string{"veth", "docker", "br-", "cni", "flannel", "cali", "virbr", "vxlan", "tun", "tap"}

func (s *HostSampler) ifNames() []string {
	b, err := s.read("proc/net/dev")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if k, _, ok := strings.Cut(l, ":"); ok && !strings.Contains(k, "|") {
			out = append(out, strings.TrimSpace(k))
		}
	}
	return out
}

func (s *HostSampler) shownIf(name string) bool {
	if len(s.cfg.Interfaces) > 0 {
		for _, x := range s.cfg.Interfaces {
			if x == name {
				return true
			}
		}
		return false
	}
	if name == "lo" || isTunnelStub(name) {
		return false
	}
	for _, p := range virtualIf {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

func (s *HostSampler) network(out *HostSample, dt float64, unav func(string, string)) {
	b, err := s.read("proc/net/dev")
	if err != nil {
		unav("interfaces", reasonOf(err))
		return
	}
	cur := map[string]ifCounters{}
	var names []string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.Contains(k, "|") {
			continue
		}
		name := strings.TrimSpace(k)
		f := strings.Fields(v)
		if len(f) < 16 || !s.shownIf(name) || !ValidObject(name) {
			continue
		}
		cur[name] = ifCounters{parseFloatOrZero(f[0]), parseFloatOrZero(f[1]), parseFloatOrZero(f[2]), parseFloatOrZero(f[3]), parseFloatOrZero(f[8]), parseFloatOrZero(f[9]), parseFloatOrZero(f[10]), parseFloatOrZero(f[11])}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 16 {
		names = names[:16]
	}
	var rx, tx float64
	have := false
	for _, n := range names {
		c := cur[n]
		p, ok := s.previous.ifs[n]
		if !ok || dt <= 0 {
			continue
		}
		d := ifCounters{nonNeg(c.rxB - p.rxB), nonNeg(c.rxP - p.rxP), nonNeg(c.rxE - p.rxE), nonNeg(c.rxD - p.rxD), nonNeg(c.txB - p.txB), nonNeg(c.txP - p.txP), nonNeg(c.txE - p.txE), nonNeg(c.txD - p.txD)}
		out.Snapshot.Interfaces = append(out.Snapshot.Interfaces, InterfaceSnapshot{Name: n, RxBytesPerS: d.rxB / dt, TxBytesPerS: d.txB / dt, RxPacketsPerS: d.rxP / dt, TxPacketsPerS: d.txP / dt,
			ErrorsPerS: (d.rxE + d.txE) / dt, DropsPerS: (d.rxD + d.txD) / dt})
		out.Objects = append(out.Objects, HostObjectSample{Object: n, Kind: "interface", counters: map[string]float64{
			"server.net_rx_bytes": d.rxB, "server.net_tx_bytes": d.txB, "server.net_errors": d.rxE + d.txE, "server.net_drops": d.rxD + d.txD}})
		rx += d.rxB / dt
		tx += d.txB / dt
		have = true
	}
	s.previous.ifs = cur
	if have {
		out.Now.NetRxBytesPerS, out.Now.NetTxBytesPerS = ptr(rx), ptr(tx)
	}
}

// TCP states of /proc/net/tcp (hex) -> index into the counts of tcp().
var tcpStates = map[string]int{"01": 0, "02": 1, "03": 2, "04": 3, "05": 3, "06": 4, "08": 5, "09": 6, "0B": 7, "0A": 8}

// procTCPMax: above this many sockets (sockstat) the per-state scan of
// /proc/net/tcp{,6} is skipped. The kernel formats every line, about
// 1.7-2.5 µs per socket: 50000 lines took 56-61 ms (FEAT-11 measurement
// finding 6), 19800 lines 34-50 ms, about 0.35 % of a core at one sample
// per 10 s. Background load must stay under 0.2 %
// of a core (20 ms per 10 s); 5000 sockets keep the scan near 10 ms even
// at the slow end.
const procTCPMax = 5000

// procTCPLines caps the lines one scan reads (without sockstat totals the
// scan is the only source).
const procTCPLines = 20000

// procTCPBudget: the scan is also skipped when the cost per socket of the
// last scans predicts more than this (a slow or busy machine).
const procTCPBudget = 10 * time.Millisecond

// sockstat holds the TCP totals of /proc/net/sockstat and sockstat6.
type sockstat struct {
	inuse, orphan, tw int64
	ok                bool
}

func (s *HostSampler) sockstat() sockstat {
	var st sockstat
	for _, f := range []struct{ file, prefix string }{{"proc/net/sockstat", "TCP:"}, {"proc/net/sockstat6", "TCP6:"}} {
		b, err := s.read(f.file)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, f.prefix) {
				continue
			}
			st.ok = true
			fl := strings.Fields(l)
			for i := 1; i+1 < len(fl); i += 2 {
				n, _ := strconv.ParseInt(fl[i+1], 10, 64)
				switch fl[i] {
				case "inuse":
					st.inuse += n
				case "orphan":
					st.orphan += n
				case "tw":
					st.tw += n
				}
			}
		}
	}
	return st
}

// tcpStateField returns the 4th whitespace-separated field (st) of a
// /proc/net/tcp line without allocating.
func tcpStateField(l []byte) []byte {
	field := 0
	i := 0
	for i < len(l) {
		for i < len(l) && (l[i] == ' ' || l[i] == '\t') {
			i++
		}
		j := i
		for j < len(l) && l[j] != ' ' && l[j] != '\t' && l[j] != '\n' {
			j++
		}
		if j == i {
			return nil
		}
		if field == 3 {
			return l[i:j]
		}
		field++
		i = j
	}
	return nil
}

// scanProcTCP counts sockets per state; false when no file could be read.
// It keeps the cost per socket for scanWorth.
func (s *HostSampler) scanProcTCP(counts *[9]int64) bool {
	t0 := time.Now()
	ok := false
	lines := 0
	defer func() {
		if lines >= 100 {
			ns := float64(time.Since(t0).Nanoseconds()) / float64(lines)
			if s.previous.tcpNsPerSocket == 0 {
				s.previous.tcpNsPerSocket = ns
			} else {
				s.previous.tcpNsPerSocket = 0.7*s.previous.tcpNsPerSocket + 0.3*ns
			}
		}
	}()
	for _, f := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		fh, err := os.Open(s.path(f))
		if err != nil {
			continue
		}
		ok = true
		r := bufio.NewReaderSize(fh, 64<<10)
		first := true
		for lines <= procTCPLines {
			l, err := r.ReadSlice('\n')
			if len(l) > 0 && !first {
				lines++
				if st := tcpStateField(l); len(st) == 2 {
					if i, ok := tcpStates[string(st)]; ok {
						counts[i]++
					}
				}
			}
			first = false
			if err != nil {
				break
			}
		}
		fh.Close()
	}
	return ok
}

// scanWorth reports whether the per-state scan fits: at most procTCPMax
// sockets and a predicted cost within procTCPBudget.
func (s *HostSampler) scanWorth(ss sockstat) bool {
	if !ss.ok {
		return true // no totals: the scan is the only source
	}
	n := ss.inuse + ss.tw
	if n > procTCPMax {
		return false
	}
	return s.previous.tcpNsPerSocket == 0 || time.Duration(float64(n)*s.previous.tcpNsPerSocket) <= procTCPBudget
}

func (s *HostSampler) tcp(out *HostSample, dt float64, unav func(string, string)) {
	t := &TCPSnapshot{Source: "proc"}
	var counts [9]int64
	ss := s.sockstat()
	// The cheap totals first: with many sockets the state scan is skipped.
	scanned := false
	if s.scanWorth(ss) {
		scanned = s.scanProcTCP(&counts)
	}
	if !scanned {
		if !ss.ok {
			unav("tcp", "not_present")
			return
		}
		t.Source = "sockstat"
		t.InUse, t.Orphan = ptr(ss.inuse), ptr(ss.orphan)
		counts = [9]int64{}
		counts[0], counts[4] = ss.inuse, ss.tw
	}
	t.Established, t.SynSent, t.SynRecv, t.FinWait, t.TimeWait, t.CloseWait, t.LastAck, t.Closing = counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6], counts[7]
	if scanned {
		// FEAT-04 amendment: sockstat has no listen count; null, never 0.
		t.Listen = ptr(counts[8])
	}
	drops, retrans := s.netstatValue("proc/net/netstat", "TcpExt:", "ListenDrops"), s.netstatValue("proc/net/snmp", "Tcp:", "RetransSegs")
	if drops >= 0 && s.previous.ok && dt > 0 && s.previous.drops >= 0 {
		d := nonNeg(drops - s.previous.drops)
		t.ListenDropsPerS = ptr(d / dt)
		out.Counters["server.tcp_listen_drops"] = d
	}
	if retrans >= 0 && s.previous.ok && dt > 0 && s.previous.retrans >= 0 {
		d := nonNeg(retrans - s.previous.retrans)
		t.RetransPerS = ptr(d / dt)
		out.Counters["server.tcp_retransmits"] = d
	}
	s.previous.drops, s.previous.retrans = drops, retrans
	out.Snapshot.TCP = t
	out.Gauges["server.tcp_established"] = float64(t.Established)
	out.Gauges["server.tcp_syn_recv"] = float64(t.SynRecv)
	out.Gauges["server.tcp_time_wait"] = float64(t.TimeWait)
	out.Gauges["server.tcp_close_wait"] = float64(t.CloseWait)
}

// netstatValue reads a "Prefix: names" / "Prefix: values" pair (-1 if absent).
func (s *HostSampler) netstatValue(file, prefix, name string) float64 {
	b, err := s.read(file)
	if err != nil {
		return -1
	}
	var hdr []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, prefix) {
			continue
		}
		f := strings.Fields(l)
		if hdr == nil {
			hdr = f
			continue
		}
		for i, h := range hdr {
			if h == name && i < len(f) {
				return parseFloatOrZero(f[i])
			}
		}
		return -1
	}
	return -1
}

func (s *HostSampler) conntrackFiles(out *HostSample, unav func(string, string)) {
	cb, err1 := s.read("proc/sys/net/netfilter/nf_conntrack_count")
	mb, err2 := s.read("proc/sys/net/netfilter/nf_conntrack_max")
	switch {
	case out.Snapshot.Environment.Container && out.Snapshot.Environment.NetNamespace == "own":
		// The count of an own namespace is not the server's table (spec
		// FEAT-11 containers): say so instead of showing 0 of the global max.
		unav("conntrack", "container_hidden")
	case err1 == nil && err2 == nil:
		c := &ConntrackSnapshot{Count: int64(parseFloatOrZero(strings.TrimSpace(string(cb)))), Max: int64(parseFloatOrZero(strings.TrimSpace(string(mb))))}
		if c.Max > 0 {
			out.Snapshot.Conntrack = c
			out.Gauges["server.conntrack_used_ratio"] = ratio(float64(c.Count), float64(c.Max))
		}
	case out.Snapshot.Environment.Container && out.Snapshot.Environment.NetNamespace != "host":
		unav("conntrack", "container_hidden")
	default:
		e := err1
		if e == nil {
			e = err2
		}
		unav("conntrack", reasonOf(e))
	}
	if b, err := s.read("proc/sys/fs/file-nr"); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 3 {
			fl := &OpenFilesSnapshot{Open: int64(parseFloatOrZero(f[0])), Max: int64(parseFloatOrZero(f[2]))}
			if fl.Max > 0 {
				out.Snapshot.Files = fl
				out.Gauges["server.files_open_ratio"] = ratio(float64(fl.Open), float64(fl.Max))
			}
		}
	} else {
		unav("files", reasonOf(err))
	}
}

func (s *HostSampler) container(out *HostSample, dt float64) {
	env := out.Snapshot.Environment
	if !env.Container {
		return
	}
	if env.Cgroup != "v2" {
		out.Snapshot.Unavailable = append(out.Snapshot.Unavailable, UnavailableArea{"container", "cgroup_v1"})
		return
	}
	dir := s.cgroupDir()
	c := &ContainerSnapshot{}
	cores := float64(len(s.previous.cores))
	if cores == 0 {
		cores = float64(runtime.NumCPU())
	}
	if b, err := s.read(filepath.Join(dir, "cpu.max")); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 && f[0] != "max" {
			if p := parseFloatOrZero(f[1]); p > 0 {
				c.CPULimitCores = ptr(parseFloatOrZero(f[0]) / p)
			}
		}
	}
	if b, err := s.read(filepath.Join(dir, "cpu.stat")); err == nil {
		s.containerCPU(out, c, string(b), cores, dt)
	}
	if b, err := s.read(filepath.Join(dir, "memory.current")); err == nil {
		c.MemoryUsedBytes = int64(parseFloatOrZero(strings.TrimSpace(string(b))))
		out.Gauges["container.memory_used"] = float64(c.MemoryUsedBytes)
	}
	if b, err := s.read(filepath.Join(dir, "memory.max")); err == nil {
		if v := strings.TrimSpace(string(b)); v != "max" {
			c.MemoryLimitBytes = ptr(int64(parseFloatOrZero(v)))
		}
	}
	if b, err := s.read(filepath.Join(dir, "memory.events")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "oom_kill "); ok {
				c.OOMKills = int64(parseFloatOrZero(v))
			}
		}
	}
	out.Snapshot.Container = c
}

// cgroupDir returns the cgroup v2 directory of this process: the delegated
// path from /proc/self/cgroup when it exists, else the mount root.
func (s *HostSampler) cgroupDir() string {
	dir := "sys/fs/cgroup"
	if b, err := s.read("proc/self/cgroup"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if p, ok := strings.CutPrefix(l, "0::"); ok && p != "/" {
				if _, err := os.Stat(s.path(filepath.Join(dir, p))); err == nil {
					dir = filepath.Join(dir, p)
				}
			}
		}
	}
	return dir
}

// containerCPU reads the cgroup's cpu.stat usage counters and fills the
// CPU usage and throttling ratios from the delta to the last sample.
func (s *HostSampler) containerCPU(out *HostSample, c *ContainerSnapshot, stat string, cores, dt float64) {
	var usage, throt, periods float64
	for _, l := range strings.Split(stat, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "usage_usec":
			usage = parseFloatOrZero(f[1])
		case "nr_throttled":
			throt = parseFloatOrZero(f[1])
		case "nr_periods":
			periods = parseFloatOrZero(f[1])
		}
	}
	if s.previous.ok && dt > 0 && s.previous.cgUsage > 0 {
		limit := cores
		if c.CPULimitCores != nil {
			limit = *c.CPULimitCores
		}
		c.CPUUsage = ratio((usage-s.previous.cgUsage)/1e6/dt, limit)
		c.CPUThrottled = ratio(throt-s.previous.cgThrot, periods-s.previous.cgPeriod)
		out.Gauges["container.cpu_usage"] = c.CPUUsage
		out.Gauges["container.cpu_throttled"] = c.CPUThrottled
	}
	s.previous.cgUsage, s.previous.cgThrot, s.previous.cgPeriod = usage, throt, periods
}
