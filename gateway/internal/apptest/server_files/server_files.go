// Package server_files makes the files of a server in a test, from which the monitoring
// reads how the server is doing.
package server_files

import (
	"os"
	"path/filepath"
	"testing"
)

// NewRoot writes a small /proc and /sys tree of a container with network_mode host
// (TEST ONLY values) and returns its root.
func NewRoot(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		".dockerenv":   "",
		"proc/stat":    "cpu  1000 0 500 8000 100 0 0 10 0 0\ncpu0 500 0 250 4000 50 0 0 5 0 0\ncpu1 500 0 250 4000 50 0 0 5 0 0\nintr 1\n",
		"proc/loadavg": "0.50 0.40 0.30 1/200 1234\n",
		"proc/meminfo": "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    6000000 kB\nCached:          3000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        2000000 kB\n",
		"proc/vmstat":  "pswpin 100\noom_kill 2\n",
		"proc/uptime":  "86400.00 1000.00\n",
		"proc/self/mountinfo": "24 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n25 24 0:22 / /proc rw - proc proc rw\n" +
			"30 24 8:16 / /var/lib/docker rw,relatime - ext4 /dev/sdb rw\n",
		"proc/self/cgroup": "0::/system.slice/docker-abc.scope\n",
		"proc/self/stat":   "1 (schild) S 0 1 1 0 -1 4194560 100 0 0 0 200 100 0 0 20 0 12 0 100 100000000 5000 18446744073709551615\n",
		"proc/diskstats":   "   8       1 sda1 100 0 2000 50 200 0 4000 100 0 300 150 0 0 0 0\n   8      16 sdb 10 0 200 5 20 0 400 10 0 30 15 0 0 0 0\n",
		"proc/net/dev": "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 100000 1000 0 0 0 0 0 0 200000 2000 0 0 0 0 0 0\ndocker0: 5000 50 0 0 0 0 0 0 5000 50 0 0 0 0 0 0\n",
		"proc/net/tcp": "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n" +
			"   1: 0100007F:0050 0200007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 2\n" +
			"   2: 0100007F:0050 0200007F:C001 06 00000000:00000000 00:00000000 00000000     0        0 3\n",
		"proc/net/tcp6":    "  sl  local_address remote st\n",
		"proc/net/netstat": "TcpExt: SyncookiesSent ListenOverflows ListenDrops\nTcpExt: 0 0 5\n",
		"proc/net/snmp":    "Tcp: RtoAlgorithm RetransSegs\nTcp: 1 40\n",
		"proc/sys/net/netfilter/nf_conntrack_count":                  "2000\n",
		"proc/sys/net/netfilter/nf_conntrack_max":                    "262144\n",
		"proc/sys/fs/file-nr":                                        "9000 0 1048576\n",
		"sys/fs/cgroup/cgroup.controllers":                           "cpu memory\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/cpu.max":        "200000 100000\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/cpu.stat":       "usage_usec 1000000\nnr_periods 100\nnr_throttled 0\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/memory.current": "200000000\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/memory.max":     "1000000000\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/memory.events":  "oom 0\noom_kill 0\n",
		"etc/os-release": "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n",
	}
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"var/lib/docker", "proc/self/fd/0", "proc/self/fd/1"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	return root
}
