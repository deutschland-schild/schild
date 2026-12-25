package host_check

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
)

// ---------------------------------------------------------------- logrotate

// logrotateScheduled finds logrotate and how it is started (timer link or
// cron.daily, the link logic of updates.automatic).
func (c *checker) logrotateScheduled() (installed bool, sched string) {
	installed = exists(c.env, "/usr/sbin/logrotate") || exists(c.env, "/sbin/logrotate")
	for _, d := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if p := d + "/timers.target.wants/logrotate.timer"; exists(c.env, p) {
			return installed, p
		}
	}
	if p := "/etc/cron.daily/logrotate"; exists(c.env, p) {
		return installed, p
	}
	return installed, ""
}

func (c *checker) checkLogrotateRuns(st *logState) {
	installed, sched := c.logrotateScheduled()
	// logs.logrotate_missing
	const mid = "logs.logrotate_missing"
	if installed && sched != "" {
		src := "systemd"
		expl := "Der Timer von logrotate ist aktiv."
		if strings.HasPrefix(sched, "/etc/cron") {
			src, expl = "logrotate_conf", "logrotate läuft täglich über cron."
		}
		c.add(ok(mid, areaLogs, "logrotate läuft täglich", expl, hc.Evidence{Source: src, Path: sched, Enabled: bp(true)}))
	} else {
		sev := "info"
		if st.sawLargeAny {
			sev = "medium"
		}
		fix := fixLogrotateTimer
		if !installed {
			fix = fixLogrotateApt
			if c.facts.family == "rhel" {
				fix = fixLogrotateDnf
			}
		}
		ev := hc.Evidence{Source: "systemd", Path: "/usr/sbin/logrotate", Enabled: bp(false)}
		c.add(finding(mid, areaLogs, sev, "logrotate läuft nicht", "logrotate ist nicht installiert oder läuft nicht regelmäßig. Logdateien unter /var/log werden dann nicht gekürzt.", fix, ev))
	}
	// logs.logrotate_stale
	const sid = "logs.logrotate_stale"
	if !installed || sched == "" {
		c.add(unreadable(sid, areaLogs, "Wann logrotate zuletzt lief, lässt sich nur prüfen, wenn es regelmäßig läuft.", ReasonNotConfigured, "", hc.Evidence{Source: "logrotate_status"}))
		return
	}
	var status string
	var mt time.Time
	for _, p := range []string{"/var/lib/logrotate/status", "/var/lib/logrotate/logrotate.status"} {
		fi, err := c.env.Stat(p)
		if err == nil {
			status, mt = p, fi.ModTime()
			break
		}
		if errors.Is(err, fs.ErrPermission) {
			c.add(unreadable(sid, areaLogs, "Wann logrotate zuletzt lief, ließ sich nicht lesen.", ReasonPermission, NeedsRoot, hc.Evidence{Source: "logrotate_status", Path: p}))
			return
		}
	}
	now := c.env.Now()
	if status == "" {
		c.add(ok(sid, areaLogs, "logrotate ist noch nicht gelaufen", "logrotate hat noch keine Statusdatei angelegt, etwa auf einem frisch installierten Server.", hc.Evidence{Source: "logrotate_status"}))
		return
	}
	ev := hc.Evidence{Source: "logrotate_status", Path: status, Date: mt.UTC().Format("2006-01-02")}
	recentBoot := false
	if bt, err := bootTime(c.env); err == nil && now.Sub(time.Unix(bt, 0)) < bootGrace {
		recentBoot = true
	}
	if now.Sub(mt) <= staleAfter || recentBoot {
		c.add(ok(sid, areaLogs, "logrotate läuft", fmt.Sprintf("logrotate ist zuletzt am %s gelaufen.", germanDate(mt)), ev))
		return
	}
	sev := "low"
	if st.largeFinds > 0 {
		sev = "medium"
	}
	c.add(finding(sid, areaLogs, sev, "logrotate ist länger nicht gelaufen",
		fmt.Sprintf("logrotate ist zuletzt am %s gelaufen. Normal ist einmal am Tag. %s zeigt, woran es hängt.", germanDate(mt), fixLogrotateDebug), fixLogrotateDebug, ev))
}

var lrConfName = regexp.MustCompile(`^/etc/logrotate\.(conf|d/[A-Za-z0-9._@+-]{1,64})$`)

// configCollector adds the findings of logs.logrotate_config, at most one
// per subject, in order, and counts them.
type configCollector struct {
	c     *checker
	seen  map[string]bool
	count int
}

func (cc *configCollector) add(f hc.Finding) {
	if cc.seen[f.Subject] || !subjectRe.MatchString(f.Subject) || cc.count >= 100 {
		return
	}
	cc.seen[f.Subject] = true
	cc.count++
	cc.c.add(f)
}

// checkLogrotateConfig: config files logrotate skips, duplicate log paths,
// writable log directories without su, and the cross-check with schild's
// Caddyfile.
func (c *checker) checkLogrotateConfig(st *logState) {
	const id = "logs.logrotate_config"
	if st.conf.dirErr != "" {
		c.add(unreadable(id, areaLogs, "Die Regeln in /etc/logrotate.d ließen sich nicht lesen.", st.conf.dirErr, NeedsRoot, hc.Evidence{Source: "logrotate_conf", Path: logrotateDir}))
		return
	}
	cc := &configCollector{c: c, seen: map[string]bool{}}
	// Caddy (schild's own Caddyfile) first: medium.
	c.checkCaddyOutputs(st, cc)
	// Rule files logrotate skips.
	c.checkSkippedRules(st, cc)
	// Duplicate log paths and writable log directories without su.
	c.checkRuleFileTargets(st, cc)
	if cc.count == 0 {
		ev := hc.Evidence{Source: "logrotate_conf", Path: logrotateDir, Count: i64p(int64(len(st.conf.rules)))}
		if !st.conf.confFound && len(st.conf.rules) == 0 {
			c.add(ok(id, areaLogs, "Regeln von logrotate", "Es gibt keine logrotate-Regeln, die sich prüfen ließen.", ev))
			return
		}
		c.add(ok(id, areaLogs, "Regeln von logrotate", "logrotate liest alle Regeldateien, keine Logdatei steht doppelt.", ev))
	}
}

// caddyFinding reports the cross-check of one Caddyfile output: no rule,
// a rule without copytruncate, double rotation, or fine (ok). The caller
// sets the subject.
func caddyFinding(id, path string, rollDisabled bool, rules []lrRule, ev hc.Evidence) hc.Finding {
	var f hc.Finding
	switch {
	case rollDisabled && len(rules) == 0:
		f = finding(id, areaLogs, "medium", "Caddy-Log wird nicht richtig rotiert",
			"Caddy schreibt "+path+" selbst und öffnet die Datei nach dem Umbenennen nicht neu. Ohne copytruncate landet das Log weiter in der alten Datei. Bisher erfasst keine logrotate-Regel die Datei.", "", ev)
		f.FixConfig = logrotateFix(id, path, 14, 200)
	case rollDisabled && !rules[0].copytruncate:
		f = finding(id, areaLogs, "medium", "Caddy-Log wird nicht richtig rotiert",
			"Caddy schreibt "+path+" selbst und öffnet die Datei nach dem Umbenennen nicht neu. Ohne copytruncate landet das Log weiter in der alten Datei. Ergänze copytruncate in der Regel in "+rules[0].file+".", "", ev)
	case !rollDisabled && len(rules) > 0:
		f = finding(id, areaLogs, "medium", "Caddy-Log wird doppelt rotiert",
			"Caddy rotiert "+path+" selbst, und die logrotate-Regel in "+rules[0].file+" tut es auch. Eine von beiden reicht: roll_disabled im Caddyfile oder die Regel entfernen.", "", ev)
	default:
		what := "Caddy rotiert " + path + " selbst."
		if rollDisabled {
			what = "Eine logrotate-Regel mit copytruncate rotiert " + path + "."
		}
		f = ok(id, areaLogs, "Rotation des Caddy-Logs", what, ev)
	}
	return f
}

// checkCaddyOutputs cross-checks every log output of schild's Caddyfile
// with the logrotate rules that cover it.
func (c *checker) checkCaddyOutputs(st *logState, cc *configCollector) {
	const id = "logs.logrotate_config"
	p := c.opts.Caddyfile
	if p == "" {
		return
	}
	b, err := c.env.ReadFile(p, 1<<20)
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		f := unreadable(id, areaLogs, "Das Caddyfile von schild ließ sich nicht lesen.", readErr(err), NeedsRoot, hc.Evidence{Source: "caddyfile", Path: evPath(p)})
		f.Subject = p
		cc.add(f)
	case err == nil:
		for _, o := range parseCaddyOutputs(string(b)) {
			if !subjectRe.MatchString(o.path) {
				continue
			}
			st.caddy[o.path] = o.rollDisabled
			rules := st.conf.coveringRules(o.path)
			ev := hc.Evidence{Source: "caddyfile", Path: evPath(o.path), Setting: "roll_disabled", Enabled: bp(o.rollDisabled)}
			f := caddyFinding(id, o.path, o.rollDisabled, rules, ev)
			f.Subject = o.path
			cc.add(f)
		}
	}
}

// checkSkippedRules reports the rule files logrotate skips (mode, owner or
// taboo extension).
func (c *checker) checkSkippedRules(st *logState, cc *configCollector) {
	const id = "logs.logrotate_config"
	for _, s := range st.conf.skipped {
		ev := hc.Evidence{Source: "logrotate_conf", Path: evPath(s.file)}
		var f hc.Finding
		fixable := lrConfName.MatchString(s.file)
		switch s.reason {
		case "mode":
			fix := ""
			if fixable {
				fix = "sudo chmod 0644 " + s.file
			}
			f = finding(id, areaLogs, "low", "logrotate überspringt eine Regeldatei", "logrotate überspringt "+s.file+", weil andere sie beschreiben dürfen. Die Regeln darin wirken nicht.", fix, ev)
		case "owner":
			fix := ""
			if fixable {
				fix = "sudo chown root:root " + s.file
			}
			f = finding(id, areaLogs, "low", "logrotate überspringt eine Regeldatei", "logrotate überspringt "+s.file+", weil sie nicht root gehört. Die Regeln darin wirken nicht.", fix, ev)
		default:
			f = finding(id, areaLogs, "low", "logrotate überspringt eine Regeldatei", "logrotate überspringt "+s.file+" wegen der Dateiendung. Die Regeln darin wirken nicht.", "", ev)
		}
		f.Subject = s.file
		cc.add(f)
	}
}

// ruleDirFinding reports a logrotate rule without su whose log directory
// others may write to: logrotate skips rotating the file.
func ruleDirFinding(id, target, dir, rule string, ev hc.Evidence) hc.Finding {
	f := finding(id, areaLogs, "low", "logrotate rotiert eine Logdatei nicht",
		"logrotate rotiert "+target+" nicht, weil andere das Verzeichnis "+dir+" beschreiben dürfen und die Regel in "+rule+" kein su hat.", "", ev)
	f.Subject = target
	return f
}

// checkRuleFileTargets reports log paths that stand in two logrotate rules
// and log files whose directory is writable without an su in the rule.
func (c *checker) checkRuleFileTargets(st *logState, cc *configCollector) {
	const id = "logs.logrotate_config"
	owner := map[string]string{}
	dirChecked := map[string]bool{}
	for _, r := range st.conf.rules {
		for _, p := range c.expand(r) {
			if first, dup := owner[p]; dup {
				f := finding(id, areaLogs, "low", "Logdatei in zwei logrotate-Regeln",
					p+" steht in zwei logrotate-Regeln ("+first+" und "+r.file+"). logrotate meldet dann bei jedem Lauf einen Fehler und lässt die zweite Regel aus.", "",
					hc.Evidence{Source: "logrotate_conf", Path: evPath(r.file)})
				f.Subject = p
				cc.add(f)
				continue
			}
			owner[p] = r.file
			if r.su {
				continue
			}
			d := path.Dir(p)
			if dirChecked[d] || !exists(c.env, p) {
				continue
			}
			dirChecked[d] = true
			dst, err := c.env.Stat(d)
			if err != nil {
				continue
			}
			m := dst.Mode().Perm()
			if m&0o002 != 0 || m&0o020 != 0 && factsOf(dst).GID != 0 {
				cc.add(ruleDirFinding(id, p, d, r.file, hc.Evidence{Source: "stat", Path: evPath(d), Setting: "su", Enabled: bp(false)}))
			}
		}
	}
}

// ---------------------------------------------------------------- large files

// previousSizes reads the sizes of large files from the previous kept
// report (growth per day).
func (c *checker) previousSizes() (map[string]int64, time.Time) {
	prev := c.opts.Previous
	if prev == nil {
		return nil, time.Time{}
	}
	t, err := time.Parse(time.RFC3339, prev.Run.StartedAt)
	if err != nil {
		return nil, time.Time{}
	}
	out := map[string]int64{}
	for _, f := range prev.Findings {
		if f.ID == "logs.large_file" && f.Subject != "" && f.Evidence.SizeBytes != nil && f.Status != hc.StatusUnreadable {
			out[f.Subject] = *f.Evidence.SizeBytes
		}
	}
	return out, t
}

// largeFileVerdict is what checkLargeFiles learned and reports about one
// large file.
type largeFileVerdict struct {
	ev      hc.Evidence
	sev     string // "" means no finding (covered by a rule or a one-off dump)
	growth  int64
	known   bool
	covered bool
}

// largeFileVerdict computes the evidence and severity of one large file:
// its growth per day when the previous report knows the file, and whether
// a logrotate rule covers it.
func (c *checker) largeFileVerdict(st *logState, lf logFile, prev map[string]int64, elapsed time.Duration) largeFileVerdict {
	v := largeFileVerdict{ev: hc.Evidence{Source: "stat", Path: evPath(lf.path), SizeBytes: i64p(lf.size)}}
	fsst, haveFS := statFS(c.env, lf.path)
	if haveFS {
		v.ev.FSPercent, v.ev.Mount = ip(pct(lf.size, fsst.Total)), evPath(fsst.Mount)
	}
	if p, ok := prev[lf.path]; ok && elapsed >= time.Hour {
		v.growth = int64(float64(lf.size-p) * float64(24*time.Hour) / float64(elapsed))
		v.known = true
		v.ev.GrowthBytesPerDay = i64p(v.growth)
	}
	v.covered = len(st.conf.coveringRules(lf.path)) > 0
	if lf.size > largeLow {
		v.sev = "low"
	}
	if haveFS && lf.size*100 > largeMediumPct*fsst.Total || haveFS && v.growth > 0 && fsst.Avail/v.growth < fillDaysMedium {
		v.sev = "medium"
	}
	if v.known && v.growth <= 0 {
		v.sev = "" // a one-off dump, not a growing log
	}
	v.ev.Enabled = bp(v.covered)
	return v
}

// checkLargeFiles reports the large files below /var/log, the log
// directories it could not read and a walk cut short; it also counts the
// uncovered findings in st.largeFinds.
func (c *checker) checkLargeFiles(st *logState) {
	const id = "logs.large_file"
	prev, prevAt := c.previousSizes()
	now := c.env.Now()
	elapsed := now.Sub(prevAt)
	emitted := 0
	for _, lf := range st.walk.files {
		if emitted >= maxLargeResults {
			break
		}
		if _, ok := st.caddy[lf.path]; ok || !subjectRe.MatchString(lf.path) {
			continue // Caddy outputs: logs.logrotate_config
		}
		v := c.largeFileVerdict(st, lf, prev, elapsed)
		var f hc.Finding
		if v.covered || v.sev == "" {
			f = largeFileOK(id, lf, v)
		} else {
			f = largeFileFinding(id, lf, v)
			st.largeFinds++
		}
		f.Subject = lf.path
		c.add(f)
		emitted++
	}
	c.reportLargeFileErrors(st, id)
	if emitted == 0 {
		c.add(ok(id, areaLogs, "Große Logdateien", "Unter /var/log ist keine Datei größer als 100 MB.", hc.Evidence{Source: "stat", Path: "/var/log", Count: i64p(int64(st.walk.entries))}))
	}
}

// largeFileOK is the ok result for a large file that is covered by a
// logrotate rule or that is a one-off dump.
func largeFileOK(id string, lf logFile, v largeFileVerdict) hc.Finding {
	what := lf.path + " ist " + humanSize(lf.size) + " groß."
	if v.covered {
		what += " Eine logrotate-Regel erfasst die Datei."
	}
	return ok(id, areaLogs, "Große Logdatei", what, v.ev)
}

// largeFileFinding is the finding for a large file without a rotation
// rule: the growth per day (when known) is part of its explanation.
func largeFileFinding(id string, lf logFile, v largeFileVerdict) hc.Finding {
	expl := lf.path + " ist " + humanSize(lf.size) + " groß"
	if v.known {
		expl += " und wächst um etwa " + humanSize(v.growth) + " pro Tag"
	}
	expl += ". Keine logrotate-Regel erfasst die Datei."
	f := finding(id, areaLogs, v.sev, "Große Logdatei ohne Rotation", expl, "", v.ev)
	f.FixConfig = logrotateFix(id, lf.path, 7, 500)
	return f
}

// reportLargeFileErrors reports the log directories the walk could not
// read and a walk that hit its bound.
func (c *checker) reportLargeFileErrors(st *logState, id string) {
	for i, d := range st.walk.denied {
		if i >= maxDeniedResults || !subjectRe.MatchString(d) {
			break
		}
		f := unreadable(id, areaLogs, "Ein Teil von /var/log ist nur für root lesbar.", ReasonPermission, NeedsRoot, hc.Evidence{Source: "stat", Path: evPath(d)})
		f.Title = "Logverzeichnis nicht lesbar"
		f.Subject = d
		c.add(f)
	}
	if st.walk.truncated {
		f := unreadable(id, areaLogs, "/var/log hat mehr Einträge, als die Prüfung in der vorgesehenen Zeit ansieht.", ReasonTimeout, "", hc.Evidence{Source: "stat", Path: "/var/log", Count: i64p(int64(st.walk.entries))})
		f.Subject = "/var/log"
		c.add(f)
	}
}
