package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl/engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/ruleset"
)

// localRepository is the repository local: the operator's files in rules.d.
type localRepository struct {
	// dependencies
	registry *RuleRegistry

	// state
	syncLock sync.Mutex // one sync at a time
	setLock  sync.Mutex // guards the fields below
	set      localSet
	loaded   bool // set was read
	// Of the last sync.
	lastReload time.Time
	lastError  string
}

// localSet is what rules.d holds at one moment.
type localSet struct {
	text  string // the directive text the WAF gets
	files []ruleset.LocalFile
	rules []localRule
}

// localRule is one rule of rules.d: a SecRule or SecAction with an id and the
// rules chained to it.
type localRule struct {
	id   int
	file string
	msg  string
	text string
}

var (
	localIDRe    = regexp.MustCompile(`\bid:'?(\d+)`)
	localMsgRe   = regexp.MustCompile(`\bmsg:'([^']*)'`)
	localChainRe = regexp.MustCompile(`[",]\s*chain\s*[,"']`)
)

func (l *localRepository) ID() string { return rules.RepoLocal }

func (l *localRepository) dir() string {
	if d := l.registry.cfg().Rules.Local.Dir; d != "" {
		return d
	}
	return config.LocalRulesDirDefault
}

// load reads rules.d at start: a directory that is not there is an empty one.
func (l *localRepository) load() error {
	set, err := readLocal(l.dir())
	if err != nil {
		return fmt.Errorf("rules.d: %w", err)
	}
	l.setLock.Lock()
	l.set, l.loaded, l.lastReload = set, true, l.registry.now()
	l.setLock.Unlock()
	return nil
}

func (l *localRepository) current() localSet {
	l.setLock.Lock()
	defer l.setLock.Unlock()
	return l.set
}

func (l *localRepository) Rules() []RepositoryRule {
	set := l.current()
	out := make([]RepositoryRule, 0, len(set.rules))
	for _, r := range set.rules {
		out = append(out, RepositoryRule{ID: strconv.Itoa(r.id), Msg: r.msg, Version: versionOf(r.text), File: r.file, SecLang: r.text,
			Input: rules.Input{Origin: rules.OriginOperator}})
	}
	return out
}

func (l *localRepository) Describe(v *ruleset.RepositoryView, _ string) {
	v.Name, v.Origin = "Eigene Regeln", "operator"
	l.setLock.Lock()
	defer l.setLock.Unlock()
	info := &ruleset.LocalInfo{Dir: l.dir(), Files: append([]ruleset.LocalFile{}, l.set.files...), LastError: l.lastError}
	if l.loaded {
		at := msg.FormatTime(l.lastReload)
		info.LastReloadAt, v.LastChangeAt = &at, &at
	}
	v.Local = info
}

func (l *localRepository) Apply(cfg *engine.Config, state string, disabled []int) {
	cfg.LocalRules, cfg.LocalRemove = "", nil
	if state == rules.StateOff {
		return
	}
	cfg.LocalRules, cfg.LocalRemove = l.current().text, disabled
}

func (l *localRepository) Reset(context.Context) error { return ruleset.ErrNotSupported }

// Sync loads rules.d again and swaps the WAF without a restart (ADR-0003). The new
// set is compiled in full next to the running one, with the other
// repositories, so it can only go live when it would also pass a start.
// Whatever goes wrong before the swap leaves the running rules in place.
func (l *localRepository) Sync(context.Context) (ruleset.SyncResult, error) {
	l.syncLock.Lock()
	defer l.syncLock.Unlock()
	res, err := l.sync()
	m := l.registry.options.Metrics
	switch {
	case err != nil:
		if m != nil {
			m.LocalRulesReloads.WithLabelValues(bodylimit.ReloadRefused).Inc()
		}
		l.registry.log().Error("local rules not reloaded, the running rules stay", "dir", l.dir(), "err", err)
	case res.Unchanged:
		if m != nil {
			m.LocalRulesReloads.WithLabelValues(bodylimit.ReloadUnchanged).Inc()
		}
		l.registry.log().Info("local rules unchanged", "dir", l.dir(), "local_rules", res.Rules)
	default:
		if m != nil {
			m.LocalRulesReloads.WithLabelValues(bodylimit.ReloadApplied).Inc()
		}
		l.registry.log().Info("local rules reloaded", "dir", l.dir(), "local_rules", res.Rules)
	}
	return res, err
}

func (l *localRepository) sync() (ruleset.SyncResult, error) {
	old := l.current()
	dir := l.dir()
	// A volume that went away looks like an empty directory to the glob, and
	// that would take every exception and every local block off in silence.
	if _, err := os.Stat(dir); err != nil && old.text != "" {
		return ruleset.SyncResult{}, l.refuse(old, &ruleset.SyncError{Code: ruleset.CodeDirMissing, Err: err})
	}
	set, err := readLocal(dir)
	if err != nil {
		return ruleset.SyncResult{}, l.refuse(old, &ruleset.SyncError{Code: ruleset.CodeReadFailed, Err: err})
	}
	if set.text == old.text {
		l.setLock.Lock()
		l.lastError = ""
		l.setLock.Unlock()
		return ruleset.SyncResult{Rules: len(set.rules), Unchanged: true}, nil
	}
	reg := l.registry
	state := reg.state(rules.RepoLocal)
	if state != rules.StateOff {
		disabled := reg.removeIDs(rules.RepoLocal, l.idsOf(set))
		if _, err := reg.options.Composer.rebuild(func(cfg *engine.Config) { cfg.LocalRules, cfg.LocalRemove = set.text, disabled }); err != nil {
			code := ruleset.CodeCompileFailed
			if errors.Is(err, errIDRange) {
				code = ruleset.CodeIDRange
			}
			return ruleset.SyncResult{}, l.refuse(old, &ruleset.SyncError{Code: code, Err: err})
		}
	} else if err := checkIDRanges(engine.Config{LocalRules: set.text}); err != nil {
		return ruleset.SyncResult{}, l.refuse(old, &ruleset.SyncError{Code: ruleset.CodeIDRange, Err: err})
	}
	now := reg.now()
	l.setLock.Lock()
	l.set, l.loaded, l.lastReload, l.lastError = set, true, now, ""
	l.setLock.Unlock()
	if reg.options.OnLocal != nil {
		reg.options.OnLocal(set.text)
	}
	added, removed := diffIDs(old.rules, set.rules)
	reg.emitUpdated(now, events.RepositoryUpdated{Repository: rules.RepoLocal, Outcome: "reloaded", RulesLoaded: len(set.rules)}, added, nil, removed,
		"local rules reloaded")
	return ruleset.SyncResult{Rules: len(set.rules)}, nil
}

func (l *localRepository) idsOf(set localSet) map[int]bool {
	m := make(map[int]bool, len(set.rules))
	for _, r := range set.rules {
		m[r.id] = true
	}
	return m
}

// refuse notes a refused sync and writes its event.
func (l *localRepository) refuse(old localSet, e *ruleset.SyncError) error {
	l.setLock.Lock()
	l.lastError = e.Error()
	if len(l.lastError) > 512 {
		l.lastError = l.lastError[:512]
	}
	l.setLock.Unlock()
	l.registry.emitUpdated(l.registry.now(), events.RepositoryUpdated{Repository: rules.RepoLocal, Outcome: "refused", Code: e.Code, RulesLoaded: len(old.rules)},
		nil, nil, nil, "local rules refused: "+e.Code)
	return e
}

// readLocal reads the *.conf files of dir in name order.
func readLocal(dir string) (localSet, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	sort.Strings(files)
	var set localSet
	var b strings.Builder
	set.files = []ruleset.LocalFile{}
	for _, f := range files {
		c, err := os.ReadFile(f)
		if err != nil {
			return localSet{}, err
		}
		name := filepath.Base(f)
		b.WriteString("# " + name + "\n")
		b.Write(c)
		b.WriteString("\n")
		rs := parseLocal(name, string(c))
		set.rules = append(set.rules, rs...)
		set.files = append(set.files, ruleset.LocalFile{Name: name, Rules: len(rs)})
	}
	set.text = b.String()
	return set, nil
}

// parseLocal finds the rules of one file: every SecRule or SecAction with an
// id, with the rules chained to it. Continuation lines are joined first.
func parseLocal(file, text string) []localRule {
	var out []localRule
	var cur *localRule
	inChain := false
	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "SecRule") && !strings.HasPrefix(l, "SecAction") {
			continue
		}
		if m := localIDRe.FindStringSubmatch(l); m != nil {
			id, _ := strconv.Atoi(m[1])
			out = append(out, localRule{id: id, file: file, text: l})
			cur = &out[len(out)-1]
			if mm := localMsgRe.FindStringSubmatch(l); mm != nil {
				cur.msg = mm[1]
			}
		} else if inChain && cur != nil {
			cur.text += "\n    " + l
			if cur.msg == "" {
				if mm := localMsgRe.FindStringSubmatch(l); mm != nil {
					cur.msg = mm[1]
				}
			}
		} else {
			inChain = false
			continue
		}
		inChain = localChainRe.MatchString(l)
	}
	return out
}

func versionOf(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:6])
}

func diffIDs(old, cur []localRule) (added, removed []string) {
	was := map[int]bool{}
	for _, r := range old {
		was[r.id] = true
	}
	is := map[int]bool{}
	for _, r := range cur {
		is[r.id] = true
		if !was[r.id] {
			added = append(added, strconv.Itoa(r.id))
		}
	}
	for _, r := range old {
		if !is[r.id] {
			removed = append(removed, strconv.Itoa(r.id))
		}
	}
	return added, removed
}

var _ Repository = (*localRepository)(nil)
