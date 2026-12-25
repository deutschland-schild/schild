package host_check

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
)

// ---------------------------------------------------------------- journald

// parseSystemdSize parses a journald size ("1G", "512M", "infinity").
// ok is false for anything else (percentages, garbage).
func parseSystemdSize(v string) (n int64, infinite, ok bool) {
	v = strings.TrimSpace(v)
	if v == "infinity" {
		return 0, true, true
	}
	if v == "" {
		return 0, false, false
	}
	mult := int64(1)
	switch v[len(v)-1] {
	case 'K':
		mult = kib
	case 'M':
		mult = mib
	case 'G':
		mult = gib
	case 'T':
		mult = 1 << 40
	case 'P':
		mult = 1 << 50
	case 'E':
		mult = 1 << 60
	}
	num := v
	if mult > 1 {
		num = v[:len(v)-1]
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil || f < 0 {
		return 0, false, false
	}
	return int64(f * float64(mult)), false, true
}

// journaldSettings reads Storage and SystemMaxUse from journald.conf and
// its drop-ins (later files win; /etc beats /run beats /usr/lib).
func (c *checker) journaldSettings() (storage, maxUse string, found bool) {
	files := []string{}
	if exists(c.env, "/etc/systemd/journald.conf") {
		files = append(files, "/etc/systemd/journald.conf")
		found = true
	}
	drop := map[string]string{}
	for _, d := range []string{"/usr/lib/systemd/journald.conf.d", "/run/systemd/journald.conf.d", "/etc/systemd/journald.conf.d"} {
		ms, _ := c.env.Glob(d + "/*.conf")
		for _, m := range ms {
			drop[path.Base(m)] = m
		}
	}
	names := make([]string, 0, len(drop))
	for n := range drop {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		files = append(files, drop[n])
	}
	for _, f := range files {
		b, err := c.env.ReadFile(f, 64<<10)
		if err != nil {
			continue
		}
		section := ""
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || l[0] == '#' || l[0] == ';' {
				continue
			}
			if strings.HasPrefix(l, "[") {
				section = l
				continue
			}
			if section != "[Journal]" {
				continue
			}
			k, v, okk := strings.Cut(l, "=")
			if !okk {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Storage":
				storage = strings.TrimSpace(v)
			case "SystemMaxUse":
				maxUse = strings.TrimSpace(v)
			}
		}
	}
	return storage, maxUse, found
}

func (c *checker) checkJournald() {
	const id = "logs.journald_size"
	const jdir = "/var/log/journal"
	storage, maxUse, found := c.journaldSettings()
	if !found && !exists(c.env, jdir) && !exists(c.env, "/usr/lib/systemd/systemd-journald") && !exists(c.env, "/lib/systemd/systemd-journald") {
		c.add(unreadable(id, areaLogs, "Auf diesem Server gibt es kein systemd-Journal.", ReasonNotInstalled, "", hc.Evidence{Source: "journald_conf"}))
		return
	}
	if storage == "" {
		storage = "auto"
	}
	persistent := storage == "persistent" || storage == "auto" && exists(c.env, jdir)
	if !persistent {
		c.add(ok(id, areaLogs, "Größe des Journals", "Das Journal liegt nur im Arbeitsspeicher und wächst nicht auf der Platte.",
			hc.Evidence{Source: "journald_conf", Setting: "Storage", Value: tokp(storage)}))
		return
	}
	size, err := c.dirSize(jdir, 2)
	if err != nil {
		c.add(unreadable(id, areaLogs, "Die Größe des Journals ließ sich nicht lesen.", readErr(err), NeedsGroupJournal, hc.Evidence{Source: "stat", Path: jdir}))
		return
	}
	ev := hc.Evidence{Source: "journald_conf", Path: jdir, SizeBytes: i64p(size)}
	fsst, haveFS := statFS(c.env, jdir)
	share := ""
	if haveFS {
		p := pct(size, fsst.Total)
		ev.FSPercent, ev.Mount = ip(p), evPath(fsst.Mount)
		share = fmt.Sprintf(" (%d %% von %s)", p, fsst.Mount)
	}
	n, inf, parsed := parseSystemdSize(maxUse)
	raised := maxUse != "" && parsed && (inf || n > journalMax)
	if raised {
		ev.Setting, ev.Value = "SystemMaxUse", tokp(maxUse)
	}
	over := size > journalMax || haveFS && size*100 > int64(journalMaxPct)*fsst.Total
	if !over && !raised {
		c.add(ok(id, areaLogs, "Größe des Journals", fmt.Sprintf("Das Journal belegt %s%s und bleibt unter der Grenze von journald.", humanSize(size), share), ev))
		return
	}
	expl := fmt.Sprintf("Das Journal belegt %s%s. Eine feste Obergrenze hält es kleiner.", humanSize(size), share)
	if raised {
		expl += " In der Konfiguration ist SystemMaxUse auf " + maxUse + " gesetzt."
	}
	expl += " Danach journald neu starten."
	f := finding(id, areaLogs, "low", "Das Journal ist groß", expl, fixJournaldRestart, ev)
	f.FixConfig = renderedFix(id, map[string]string{"max_use_mb": "1024", "keep_free_mb": "2048"})
	c.add(f)
}

// dirSize sums the allocated size of the files below dir (stat only,
// bounded like the walk).
func (c *checker) dirSize(dir string, depth int) (int64, error) {
	var total int64
	entries := 0
	start := time.Now()
	var rec func(d string, lvl int) error
	rec = func(d string, lvl int) error {
		es, err := c.env.ReadDir(d)
		if err != nil {
			return err
		}
		for _, e := range es {
			entries++
			if entries > logWalkEntries || time.Since(start) > logWalkBudget {
				return nil
			}
			p := d + "/" + e.Name()
			switch {
			case e.Type()&fs.ModeSymlink != 0:
			case e.IsDir():
				if lvl+1 < depth {
					if err := rec(p, lvl+1); err != nil && !errors.Is(err, fs.ErrPermission) {
						return err
					}
				}
			default:
				if st, err := c.env.Stat(p); err == nil {
					total += factsOf(st).Alloc
				}
			}
		}
		return nil
	}
	err := rec(dir, 0)
	return total, err
}
