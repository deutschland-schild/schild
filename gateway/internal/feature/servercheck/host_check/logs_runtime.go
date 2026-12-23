package host_check

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
)

// logState is shared between the logs checks of one run.
type logState struct {
	conf        lrConf
	caddy       map[string]bool // roll_disabled outputs of schild's Caddyfile
	walk        logWalk
	largeFinds  int
	sawLargeAny bool // a plain file under /var/log is over 100 MiB
}

func (c *checker) checkLogs() {
	st := &logState{conf: c.loadLogrotate(), caddy: map[string]bool{}}
	st.walk = c.walkLogs()
	for _, f := range st.walk.files {
		if f.size > largeCandidate && strings.HasPrefix(f.path, "/var/log/") {
			st.sawLargeAny = true
		}
	}
	c.checkDockerLogs()
	c.checkJournald()
	c.checkLogrotateConfig(st)
	c.checkLargeFiles(st)
	c.checkLogrotateRuns(st)
}

// ---------------------------------------------------------------- walk

type logFile struct {
	path string
	size int64
}

type logWalk struct {
	files     []logFile // regular files over largeCandidate, biggest first
	denied    []string  // directories that answered permission denied
	truncated bool      // the walk hit its entry or time bound
	entries   int
}

var rotatedRe = regexp.MustCompile(`(\.[0-9]+|-[0-9]{8}|\.gz|\.xz|\.bz2|\.zst|\.lz4|\.old)$`)

// logDir is one directory on the walk stack with its depth below /var/log.
type logDir struct {
	path  string
	depth int
}

// skipLog: login records (wtmp, btmp, lastlog) are not logs to rotate here,
// and files that are already the product of a rotation are not tracked.
func skipLog(name string) bool {
	for _, n := range []string{"wtmp", "btmp", "lastlog", "faillog"} {
		if name == n || strings.HasPrefix(name, n+".") || strings.HasPrefix(name, n+"-") {
			return true
		}
	}
	return rotatedRe.MatchString(name)
}

// addLogFile records p in w when it is a regular file at or above
// largeCandidate (allocated size, stat only).
func (c *checker) addLogFile(w *logWalk, p string) {
	st, err := c.env.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	if sz := factsOf(st).Alloc; sz >= largeCandidate {
		w.files = append(w.files, logFile{p, sz})
	}
}

// walkLogDir reads one directory of the walk: it records its denied
// subdirectories and adds its large log files, pushing subdirectories on
// the stack. It reports whether the walk hit its entry or time bound.
func (c *checker) walkLogDir(w *logWalk, stack *[]logDir, d logDir, start time.Time) (truncated bool) {
	es, err := c.env.ReadDir(d.path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			w.denied = append(w.denied, d.path)
		}
		return false
	}
	for _, e := range es {
		w.entries++
		if w.entries > logWalkEntries || w.entries%256 == 0 && time.Since(start) > logWalkBudget {
			w.truncated = true
			return true
		}
		p := d.path + "/" + e.Name()
		switch {
		case e.Type()&fs.ModeSymlink != 0:
		case e.IsDir():
			if p != "/var/log/journal" && d.depth+1 < logWalkDepth {
				*stack = append(*stack, logDir{p, d.depth + 1})
			}
		case e.Type().IsRegular():
			if !skipLog(e.Name()) {
				c.addLogFile(w, p)
			}
		}
	}
	return false
}

// cleanAppPath cleans a configured app path and reports whether it is safe
// to use as a rooted path below which logs are searched.
//
// The scheme-relative spellings "//evil.example" and "/\evil.example" are
// refused before cleaning: a browser reads both as another origin, and
// path.Clean would collapse "//evil.example" to "/evil.example" so the check
// after it could no longer see the second slash. Relative paths and control
// characters are refused as well.
func cleanAppPath(p string) (string, bool) {
	if strings.HasPrefix(p, "//") || strings.HasPrefix(p, `/\`) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return "", false
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `/\`) ||
		strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return "", false
	}
	return p, true
}

// addAppLogs adds the usual app log files below the configured app paths
// (Laravel, TYPO3, Nextcloud log files) to the walk.
func (c *checker) addAppLogs(w *logWalk) {
	for _, raw := range c.opts.Apps {
		app, ok := cleanAppPath(raw)
		if !ok {
			continue
		}
		for _, g := range []string{"/storage/logs/*.log", "/var/log/*.log", "/data/*.log"} {
			ms, _ := c.env.Glob(app + g)
			for i, m := range ms {
				if i >= 100 {
					break
				}
				c.addLogFile(w, m)
			}
		}
	}
}

// walkLogs walks /var/log by stat only (depth 4, at most 5000 entries,
// 200 ms; the journal is checked by logs.journald_size) and, for configured
// app paths, the usual app log files. Symbolic links are not followed.
func (c *checker) walkLogs() logWalk {
	var w logWalk
	start := time.Now()
	stack := []logDir{{"/var/log", 0}}
	for len(stack) > 0 {
		if time.Since(start) > logWalkBudget || w.entries >= logWalkEntries {
			w.truncated = true
			break
		}
		d := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if c.walkLogDir(&w, &stack, d, start) {
			break
		}
	}
	c.addAppLogs(&w)
	sort.SliceStable(w.files, func(i, j int) bool { return w.files[i].size > w.files[j].size })
	return w
}

// ---------------------------------------------------------------- docker

type dockerLogConfig struct {
	Type   string            `json:"Type"`
	Config map[string]string `json:"Config"`
}

// boundedLog: only json-file without max-size grows without limit; local
// and journald are bounded, remote drivers write nothing locally.
func boundedLog(typ string, opts map[string]string) bool {
	if typ != "json-file" {
		return true
	}
	ms, ok := opts["max-size"]
	return ok && ms != "" && ms != "-1"
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// dockerDaemon is the logging configuration of Docker's daemon.json and
// how it was read.
type dockerDaemon struct {
	driver        string // log-driver (json-file when unset)
	opts          map[string]string
	onlyLogKeys   bool // no other keys in daemon.json: safe to render a fix
	daemonMissing bool // daemon.json does not exist
	bounded       bool // the daemon config itself caps container logs
}

// readDockerDaemon reads log-driver and log-opts from /etc/docker/daemon.json.
// ok is false after the result was already added (unreadable daemon.json).
func (c *checker) readDockerDaemon(db []byte, derr error) (dockerDaemon, bool) {
	const id = "logs.docker_unbounded"
	const daemonPath = "/etc/docker/daemon.json"
	d := dockerDaemon{driver: "json-file", opts: map[string]string{}, onlyLogKeys: true, daemonMissing: errors.Is(derr, fs.ErrNotExist)}
	if derr == nil {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(db, &m); err != nil {
			c.add(unreadable(id, areaLogs, "Die Docker-Einstellungen in /etc/docker/daemon.json ließen sich nicht lesen.", ReasonParse, "", hc.Evidence{Source: "docker_daemon", Path: daemonPath}))
			return d, false
		}
		for k, v := range m {
			switch k {
			case "log-driver":
				_ = json.Unmarshal(v, &d.driver)
			case "log-opts":
				_ = json.Unmarshal(v, &d.opts)
			default:
				d.onlyLogKeys = false
			}
		}
	} else if !d.daemonMissing {
		c.add(unreadable(id, areaLogs, "Die Docker-Einstellungen in /etc/docker/daemon.json ließen sich nicht lesen.", readErr(derr), NeedsRoot, hc.Evidence{Source: "docker_daemon", Path: daemonPath}))
		return d, false
	}
	d.bounded = boundedLog(d.driver, d.opts)
	return d, true
}

// unboundedContainer is one container whose log config has no size cap.
type unboundedContainer struct {
	id      string
	size    int64
	running bool
}

// scanContainers reads the hostconfig.json of the containers and returns
// the ones whose log config is unbounded (counted in checked). ok is false
// after the result was already added (containers directory unreadable).
func (c *checker) scanContainers(daemon dockerDaemon) (bad []unboundedContainer, checked int, ok bool) {
	const id = "logs.docker_unbounded"
	const containers = "/var/lib/docker/containers"
	es, err := c.env.ReadDir(containers)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.add(unreadable(id, areaLogs, "Die Log-Einstellungen der Docker-Container ließen sich nicht lesen.", readErr(err), NeedsRoot, hc.Evidence{Source: "docker_container", Path: containers}))
		return nil, 0, false
	}
	for _, e := range es {
		if checked >= maxContainers {
			break
		}
		cid := e.Name()
		if !e.IsDir() || !containerIDRe.MatchString(cid) {
			continue
		}
		hb, err := c.env.ReadFile(containers+"/"+cid+"/hostconfig.json", 256<<10)
		if err != nil {
			continue
		}
		checked++
		var hcfg struct {
			LogConfig dockerLogConfig `json:"LogConfig"`
		}
		if json.Unmarshal(hb, &hcfg) != nil {
			continue
		}
		typ, cfg := hcfg.LogConfig.Type, hcfg.LogConfig.Config
		if typ == "" {
			typ, cfg = daemon.driver, daemon.opts
		}
		if boundedLog(typ, cfg) {
			continue
		}
		u := unboundedContainer{id: cid}
		if st, err := c.env.Stat(containers + "/" + cid + "/" + cid + "-json.log"); err == nil {
			u.size = factsOf(st).Alloc
		}
		u.running = exists(c.env, "/run/containerd/io.containerd.runtime.v2.task/moby/"+cid) || exists(c.env, "/run/docker/containerd/"+cid)
		bad = append(bad, u)
	}
	return bad, checked, true
}

// noDocker adds the result for a host without Docker: rootless Docker or
// Podman are "nicht lesbar" (not supported), anything else is ok.
func (c *checker) noDocker(id string) {
	const daemonPath = "/etc/docker/daemon.json"
	for _, p := range []string{"/usr/bin/podman", "/usr/bin/dockerd-rootless.sh"} {
		if exists(c.env, p) {
			c.add(unreadable(id, areaLogs, "Die Container-Logs von rootless Docker oder Podman liegen an anderen Orten.", ReasonNotSupported, "", hc.Evidence{Source: "docker_daemon", Path: p}))
			return
		}
	}
	c.add(ok(id, areaLogs, "Container-Logs", "Auf diesem Server läuft kein Docker.", hc.Evidence{Source: "docker_daemon", Path: daemonPath, Enabled: bp(false)}))
}

// allBoundedExplanation is the ok explanation for a host whose containers
// all cap their logs; without any checked container the result says that
// there is nothing that could grow.
func allBoundedExplanation(checked int) string {
	if checked == 0 {
		return "Es gibt keine Container, deren Logs wachsen könnten."
	}
	return "Alle Container schreiben ihre Logs mit Obergrenze."
}

// checkDockerLogs reports logs.docker_unbounded: containers whose log
// config has no size cap and the fix in daemon.json or deploy.yml.
func (c *checker) checkDockerLogs() {
	const id = "logs.docker_unbounded"
	const daemonPath = "/etc/docker/daemon.json"
	const containers = "/var/lib/docker/containers"
	db, derr := c.env.ReadFile(daemonPath, 64<<10)
	_, lerr := c.env.Stat("/var/lib/docker")
	if errors.Is(derr, fs.ErrNotExist) && lerr != nil && !errors.Is(lerr, fs.ErrPermission) {
		c.noDocker(id)
		return
	}
	daemon, okDaemon := c.readDockerDaemon(db, derr)
	if !okDaemon {
		return
	}
	bad, checked, okScan := c.scanContainers(daemon)
	if !okScan {
		return
	}
	if len(bad) == 0 {
		c.add(ok(id, areaLogs, "Container-Logs", allBoundedExplanation(checked), hc.Evidence{Source: "docker_container", Path: daemonPath, Count: i64p(int64(checked)), Enabled: bp(daemon.bounded)}))
		return
	}
	c.reportUnboundedContainers(id, containers, daemon, bad)
}

// reportUnboundedContainers adds the finding for unbounded container logs
// with the severity of the worst container, the explanation and the fix.
func (c *checker) reportUnboundedContainers(id, containers string, daemon dockerDaemon, bad []unboundedContainer) {
	sort.SliceStable(bad, func(i, j int) bool { return bad[i].size > bad[j].size })
	big := bad[0]
	sev := "low"
	for _, b := range bad {
		if b.running || b.size > dockerLogMedium {
			sev = "medium"
		}
	}
	expl := fmt.Sprintf("Die Logs von %d Containern haben keine Obergrenze. Das größte ist %s groß (Container %s). Mit einer Grenze behält Docker nur die letzten Dateien.",
		len(bad), humanSize(big.size), big.id[:12])
	var fix *hc.FixConfig
	switch {
	case daemon.bounded:
		expl += " Docker selbst hat schon eine Grenze, diese Container wurden aber vorher angelegt."
	case daemon.daemonMissing || daemon.onlyLogKeys:
		fix = renderedFix(id, map[string]string{"max_size_mb": "10", "max_files": "5"})
	default:
		expl += " Ergänze in /etc/docker/daemon.json die Schlüssel log-driver (local) und log-opts (max-size 10m, max-file 5)."
	}
	expl += ` Mit Kamal gehört für die App und jedes Accessory in deploy.yml: logging: {options: {max-size: 10m, max-file: "5"}}.`
	expl += " Die Grenze gilt nur für neu gestartete Container, deploye danach also neu."
	f := finding(id, areaLogs, sev, "Container-Logs ohne Obergrenze", expl, "",
		hc.Evidence{Source: "docker_container", Path: evPath(containers + "/" + big.id + "/" + big.id + "-json.log"), Count: i64p(int64(len(bad))), SizeBytes: i64p(big.size), Enabled: bp(big.running)})
	f.FixConfig = fix
	c.add(f)
}
