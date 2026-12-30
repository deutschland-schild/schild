package host_check

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
)

// ---------------------------------------------------------------- formatting

// humanSize formats bytes in German (binary units, as df -h).
func humanSize(n int64) string {
	switch {
	case n >= gib:
		return strings.Replace(fmt.Sprintf("%.1f GB", float64(n)/float64(gib)), ".", ",", 1)
	case n >= mib:
		return fmt.Sprintf("%d MB", n/mib)
	case n >= kib:
		return fmt.Sprintf("%d KB", n/kib)
	}
	return fmt.Sprintf("%d Bytes", n)
}

func germanDate(t time.Time) string { return t.UTC().Format("02.01.2006") }

func pct(n, total int64) int {
	if total <= 0 {
		return 0
	}
	p := n * 100 / total
	return int(min(max(p, 0), 100))
}

// evPath returns p when it fits the contract's path pattern, else "".
func evPath(p string) string {
	if absPathRe.MatchString(p) {
		return p
	}
	return ""
}

var slugBad = regexp.MustCompile(`[^a-z0-9]+`)

// logSlug names /etc/logrotate.d/schild-<slug> after the log file: the
// file name without .log, prefixed with its directory unless that is a
// generic "log" or "logs" (/var/log/caddy/access.log: caddy-access).
func logSlug(p string) string {
	base := strings.TrimSuffix(path.Base(p), ".log")
	dir := path.Base(path.Dir(p))
	s := base
	if dir != "log" && dir != "logs" && dir != "/" && dir != "." {
		s = dir + "-" + base
	}
	s = strings.Trim(slugBad.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 48 {
		s = strings.TrimRight(s[:48], "-")
	}
	if s == "" {
		s = "log"
	}
	return s
}

// logrotateFix renders the logrotate template for one log file and checks
// the rendering against the contract (nil when the path is no valid
// template variable, e.g. outside the allowed roots).
func logrotateFix(id, file string, rotate, maxSizeMB int) *hc.FixConfig {
	ts := hc.FixTemplates[id]
	if len(ts) == 0 {
		return nil
	}
	fc := hc.RenderFix(ts[0], map[string]string{"slug": logSlug(file), "file": file, "rotate": strconv.Itoa(rotate), "max_size_mb": strconv.Itoa(maxSizeMB)})
	if !hc.FixConfigKnown(id, fc.Path, fc.Content) {
		return nil
	}
	return &fc
}

func renderedFix(id string, vars map[string]string) *hc.FixConfig {
	ts := hc.FixTemplates[id]
	if len(ts) == 0 {
		return nil
	}
	fc := hc.RenderFix(ts[0], vars)
	if !hc.FixConfigKnown(id, fc.Path, fc.Content) {
		return nil
	}
	return &fc
}
