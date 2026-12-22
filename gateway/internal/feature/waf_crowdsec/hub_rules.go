package waf_crowdsec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

func parseImage(raw []byte) *crowdsec.Set {
	if len(raw) == 0 {
		return nil
	}
	set, err := crowdsec.ParseSet(raw)
	if err != nil {
		return nil
	}
	return set
}

// candidate is one set that could load at start.
type candidate struct {
	present bool
	l       *loaded
	commit  string
	time    string // Set.Time
}

func (c candidate) contract() crowdsec.Candidate {
	return crowdsec.Candidate{Present: c.present, Valid: c.l != nil, Commit: c.commit, Time: c.time}
}

// chooseSet decides which set runs. This is the one place of that decision:
// everything about the precedence lives in crowdsec.SelectSet and here.
func (s *Source) chooseSet(ctx context.Context) *loaded {
	cfg := s.cfg()
	if cfg.State == crowdsec.StateOff {
		return nil
	}
	stored, image := s.readStored(ctx), s.readImage()
	switch crowdsec.SelectSet(cfg.State, cfg.Pin, stored.contract(), image.contract(), s.now()).Set {
	case crowdsec.SetStored:
		return stored.l
	case crowdsec.SetImage:
		return image.l
	}
	return nil
}

func (s *Source) readStored(ctx context.Context) candidate {
	raw, err := s.o.Store.Get(ctx, crowdsec.StoreKey)
	if err != nil {
		return candidate{}
	}
	c := candidate{present: true}
	var row storedRow
	if err := json.Unmarshal(raw, &row); err != nil {
		s.o.Log.Warn("crowdsec hub: stored set unreadable, not used", "err", err)
		return c
	}
	set, err := crowdsec.ParseSet(row.Set)
	if err != nil {
		s.o.Log.Warn("crowdsec hub: stored set invalid, not used", "err", err)
		return c
	}
	c.commit, c.time = set.HubCommit, set.Time()
	if !row.CostChecked {
		s.o.Log.Warn("crowdsec hub: stored set has no cost check, not used", "index", set.IndexDigest)
		return c
	}
	c.l = s.load(set, crowdsec.SetStored, row.ETag, row.IndexSkipped)
	if c.l != nil {
		if code := crowdsec.CheckSetBounds(c.l.rules); code != "" {
			s.o.Log.Warn("crowdsec hub: stored set above the bounds, not used", "index", set.IndexDigest, "code", code)
			c.l = nil
		}
	}
	return c
}

func (s *Source) readImage() candidate {
	if s.img == nil {
		return candidate{present: len(s.o.Image) > 0}
	}
	return candidate{present: true, commit: s.img.HubCommit, time: s.img.Time(), l: s.load(s.img, crowdsec.SetImage, "", nil)}
}

// image returns what the image snapshot runs, nil without a valid one. The
// first call converts and compiles it, on an update or a reset, never on a
// request path.
func (s *Source) image() *loaded {
	s.imgOnce.Do(func() {
		if s.img != nil {
			s.imgSet = s.load(s.img, crowdsec.SetImage, "", nil)
		}
	})
	return s.imgSet
}

// load converts a set again (a newer contract applies to an old set) and
// returns nil when no rule of it would run.
func (s *Source) load(set *crowdsec.Set, source, etag string, extra []crowdsec.SkippedRule) *loaded {
	rules := make([]crowdsec.SetRule, 0, len(set.Rules))
	skipped := append([]crowdsec.SkippedRule{}, extra...)
	taken := map[int]bool{}
	for _, it := range set.Rules {
		body, err := base64.StdEncoding.DecodeString(it.Content)
		if err != nil {
			continue
		}
		r, sk := crowdsec.Convert(it.Name, it.Version, it.Digest, body, it.Description)
		if sk != nil {
			skipped = append(skipped, crowdsec.SkippedRule{Name: it.Name, Version: it.Version, Code: sk.Code})
			continue
		}
		if taken[r.BaseID] {
			skipped = append(skipped, crowdsec.SkippedRule{Name: it.Name, Version: it.Version, Code: crowdsec.SkipIDCollision})
			continue
		}
		taken[r.BaseID] = true
		rules = append(rules, crowdsec.SetRule{Rule: *r, FirstSeen: it.FirstSeen, ChangedAt: it.ChangedAt})
	}
	rules, skipped = s.screen(rules, skipped)
	rules, skipped, err := s.compile(rules, skipped)
	if err != nil || len(rules) == 0 {
		s.o.Log.Warn("crowdsec hub: set does not load", "set", source, "index", set.IndexDigest, "err", err)
		return nil
	}
	sortSkipped(skipped)
	return &loaded{source: source, etag: etag, indexDigest: set.IndexDigest, commit: set.HubCommit, fetchedAt: set.FetchedAt,
		notSelected: set.NotSelected, rules: rules, skipped: skipped, extra: extra}
}

func sortSkipped(s []crowdsec.SkippedRule) {
	sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name })
}

var (
	lineRe = regexp.MustCompile(`^SecRule (\S+) "(.*)" "`)
	rxOpRe = regexp.MustCompile(`^!?@rx (.*)$`)
)

// patterns returns every @rx operator and /regex/ selector of a rule.
func patterns(r *crowdsec.SetRule) []string {
	var out []string
	for _, group := range r.SecLang {
		for _, line := range strings.Split(group, "\n") {
			m := lineRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if rx := rxOpRe.FindStringSubmatch(m[2]); rx != nil {
				out = append(out, rx[1])
			}
			for _, v := range strings.Split(m[1], "|") {
				if _, sel, ok := strings.Cut(v, ":"); ok && len(sel) > 2 && sel[0] == '/' && sel[len(sel)-1] == '/' {
					out = append(out, sel[1:len(sel)-1])
				}
			}
		}
	}
	return out
}

// screen applies what CheckIndex cannot know: the cost of every regex. Local
// rules cannot take a crowdsec id: the composer keeps every repository in its
// own range (ADR-0004).
func (s *Source) screen(rules []crowdsec.SetRule, skipped []crowdsec.SkippedRule) ([]crowdsec.SetRule, []crowdsec.SkippedRule) {
	kept := rules[:0:0]
next:
	for i := range rules {
		r := &rules[i]
		for _, p := range patterns(r) {
			if crowdsec.CheckRegexCost(p) != nil {
				skipped = append(skipped, crowdsec.SkippedRule{Name: r.Name, Version: r.Version, Code: crowdsec.SkipRegexCost})
				continue next
			}
		}
		kept = append(kept, *r)
	}
	return kept, skipped
}

// compile checks the rules alone. If the whole set fails, the rules are tried
// one by one, those that fail are skipped, and the rest must compile together.
func (s *Source) compile(rules []crowdsec.SetRule, skipped []crowdsec.SkippedRule) ([]crowdsec.SetRule, []crowdsec.SkippedRule, error) {
	if len(rules) == 0 {
		return rules, skipped, nil
	}
	if s.check(wafRules(rules)) == nil {
		return rules, skipped, nil
	}
	kept := rules[:0:0]
	for _, r := range rules {
		if err := s.check(wafRules([]crowdsec.SetRule{r})); err != nil {
			skipped = append(skipped, crowdsec.SkippedRule{Name: r.Name, Version: r.Version, Code: crowdsec.SkipCompileFailed})
			continue
		}
		kept = append(kept, r)
	}
	if err := s.check(wafRules(kept)); err != nil {
		return nil, skipped, err
	}
	return kept, skipped, nil
}

func clip(x []string) []string {
	if len(x) > maxListItems {
		return x[:maxListItems]
	}
	return x
}

func wafRules(rs []crowdsec.SetRule) []waf.HubRule {
	out := make([]waf.HubRule, len(rs))
	for i := range rs {
		r := &rs[i]
		out[i] = waf.HubRule{Name: r.Name, Version: r.Version, Label: r.Label, CVEs: clip(r.CVEs), BaseID: r.BaseID, Groups: r.SecLang}
	}
	return out
}

// Summary returns the crowdsec object and the counts of the repository.
// state is its effective state.
func (s *Source) Summary(state string) Summary {
	cfg := s.cfg()
	now := s.now()
	info := Info{SetSource: crowdsec.SetNone, AutoUpdate: *cfg.AutoUpdate, IntervalS: cfg.IntervalS, Pin: cfg.Pin, Skipped: []crowdsec.SkippedRule{}}
	if cfg.SettlingS != nil {
		info.SettlingS = *cfg.SettlingS
	}
	fillSnapshotInfo(&info, s.img, now)
	var sum Summary
	s.mu.Lock()
	defer s.mu.Unlock()
	fillCurrentInfo(&info, &sum, s.cur)
	st := s.st
	fillStatusInfo(&info, &sum, st)
	info.UpdateState = updateState(cfg, info.HubCommit, st)
	sum.Info = info
	return sum
}

// fillSnapshotInfo adds the age of the image snapshot.
func fillSnapshotInfo(info *Info, img *crowdsec.Set, now time.Time) {
	if img == nil {
		return
	}
	fetched, err := msg.ParseTime(img.FetchedAt)
	if err != nil {
		return
	}
	at, days := msg.FormatTime(fetched), max(0, int(now.Sub(fetched).Hours()/24))
	info.SnapshotAt, info.SnapshotAgeDays = &at, &days
}

// fillCurrentInfo adds what the running set holds.
func fillCurrentInfo(info *Info, sum *Summary, cur *loaded) {
	if cur == nil {
		return
	}
	info.SetSource, info.IndexSHA256, info.HubCommit = cur.source, cur.indexDigest, cur.commit
	sum.Loaded, sum.Skipped = len(cur.rules), len(cur.skipped)
	if len(cur.skipped) > 0 {
		info.Skipped = append(info.Skipped, cur.skipped...)
	}
}

// fillStatusInfo adds what a restart must not forget.
func fillStatusInfo(info *Info, sum *Summary, st persisted) {
	if st.LastCheck != "" {
		last := st.LastCheck
		info.LastCheckAt = &last
	}
	if st.LastChange != "" {
		changed := st.LastChange
		sum.LastChangeAt, info.LastChange = &changed, st.Change
	}
	info.LastRefusal = st.Refusal
}

// updateState is the state of the update the repository shows.
func updateState(cfg config.CrowdsecRules, hubCommit string, st persisted) string {
	switch {
	case cfg.State == crowdsec.StateOff:
		return "off"
	case cfg.Pin != "" && hubCommit == cfg.Pin:
		return "pinned"
	case cfg.Pin != "":
		return "pin_pending"
	case !*cfg.AutoUpdate:
		return "updates_off"
	case st.Failing && st.Refusal != nil && (st.Refusal.Code == crowdsec.RefuseFetchFailed || st.Refusal.Code == crowdsec.RefuseFetchStatus):
		return "unreachable"
	case st.Failing:
		return "refused"
	default:
		return "current"
	}
}
