package waf

import (
	"regexp"
	"sort"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Analysis summarises all matches of a transaction.
type Analysis struct {
	Matches    []Match
	CRSAnomaly int  // recomputed from CRS detection rules only
	CRSBlock   bool // CRSAnomaly >= threshold
	LocalBlock bool
	BodyError  bool // 200002, 200003 or 200009: the body or URI could not be inspected
	ArgsLimit  bool // 200004 or 200005: Coraza dropped arguments beyond SecArgumentsLimit
	Category   string
	Score      int // 0..100, >= 40 when CRS would block
	CRSInbound bool
	MatchedIDs []int // ascending, unique, excluding internal ids
	TopMsg     string
	Threshold  int
	HasHub     bool // at least one crowdsec entry in Matches
}

var severityPoints = map[types.RuleSeverity]int{
	types.RuleSeverityCritical: 5,
	types.RuleSeverityError:    4,
	types.RuleSeverityWarning:  3,
	types.RuleSeverityNotice:   2,
}

func severityName(s types.RuleSeverity) string {
	switch s {
	case types.RuleSeverityCritical:
		// Emergency (0) is also the zero value of rules without a
		// severity, so only Critical maps to "critical".
		return "critical"
	case types.RuleSeverityError:
		return "error"
	case types.RuleSeverityWarning:
		return "warning"
	case types.RuleSeverityNotice:
		return "notice"
	}
	return ""
}

var shapeVars = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true, "ARGS_NAMES": true, "ARGS_GET_NAMES": true, "ARGS_POST_NAMES": true,
	"REQUEST_URI": true, "REQUEST_FILENAME": true, "REQUEST_BASENAME": true,
	"QUERY_STRING": true, "REQUEST_BODY": true, "REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true, "REQUEST_HEADERS": true,
	"REQUEST_HEADERS_NAMES": true, "FILES": true, "FILES_NAMES": true,
}

var (
	keyRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	noLeakRe = []*regexp.Regexp{
		regexp.MustCompile(`[0-9]{1,3}[._/-][0-9]{1,3}[._/-][0-9]{1,3}[._/-][0-9]{1,3}`),
		regexp.MustCompile(`[0-9]{7,}`),
		regexp.MustCompile(`[0-9a-f]{8,}`),
		regexp.MustCompile(`[0-9a-f]{1,4}([._/-][0-9a-f]{0,4}){4,}`),
	}
)

// NoLeak mirrors common.schema.json#/$defs/noLeak.
func NoLeak(s string) bool {
	for _, re := range noLeakRe {
		if re.MatchString(s) {
			return false
		}
	}
	return true
}

func location(md types.MatchData) (string, int) {
	if md == nil {
		return "", 0
	}
	name := md.Variable().Name()
	if name == "ARGS_GET_NAMES" || name == "ARGS_POST_NAMES" {
		name = "ARGS_NAMES"
	}
	if !shapeVars[name] {
		return "", len(md.Value())
	}
	loc := name
	if k := md.Key(); k != "" && keyRe.MatchString(k) && NoLeak(k) {
		loc += ":" + k
	}
	if !NoLeak(loc) {
		loc = name
	}
	return loc, len(md.Value())
}

// Analyze classifies the matched rules of a finished transaction.
func (inst *Instance) Analyze(mrs []types.MatchedRule) *Analysis {
	a := &Analysis{Threshold: inst.Config.AnomalyThreshold}
	if a.Threshold <= 0 {
		a.Threshold = 5
	}
	scan := &matchScan{seen: map[int]bool{}, best: -1}
	for _, mr := range mrs {
		md := mr.Rule()
		id := md.ID()
		if id == 0 || scan.seen[id] {
			continue
		}
		inst.analyzeMatch(a, mr, md, scan)
	}
	sort.Ints(a.MatchedIDs)
	a.CRSBlock = a.CRSAnomaly >= a.Threshold
	a.pickTop(scan.best, len(a.Matches) > 0)
	a.Score = a.score()
	return a
}

// matchScan is the running state of one Analyze pass: the ids already filed
// (a rule once, however many of its groups matched) and the index of the
// match that currently carries the most points.
type matchScan struct {
	seen    map[int]bool
	hubSeen map[int]bool
	best    int // -1: no finding yet
}

// analyzeMatch classifies one matched rule and files it unless its kind is
// flow control (body processor selection, built-in exception, CRS paranoia
// skips and initialisation).
func (inst *Instance) analyzeMatch(a *Analysis, mr types.MatchedRule, md types.RuleMetadata, scan *matchScan) {
	id := md.ID()
	m := Match{ID: id, Msg: mr.Message(), Severity: severityName(md.Severity()), Tags: md.Tags(), Disruptive: mr.Disruptive()}
	if mds := mr.MatchedDatas(); len(mds) > 0 {
		m.Location, m.ValueLen = location(mds[0])
	}
	finding, hub := inst.classify(a, &m, md, scan)
	if hub {
		return
	}
	if finding {
		scan.record(a, &m)
	}
}

// classify sets the source of a match from its rule id and reports whether it
// is a finding and whether it is a hub match (which goes its own way: FEAT-02, a
// hub match is a finding of its own kind, no points, no Score, no MatchedIDs,
// no LocalBlock, the gate decides per rule, and several groups of one hub
// rule count once).
func (inst *Instance) classify(a *Analysis, m *Match, md types.RuleMetadata, scan *matchScan) (finding, hub bool) {
	id := md.ID()
	switch {
	case id == InternalBodyError || id == InternalMultipartError || id == InternalURIParseError:
		m.Source = SourceInternal
		a.BodyError = true
	case id == InternalArgsLimitGet || id == InternalArgsLimitPost:
		m.Source = SourceInternal
		a.ArgsLimit = true
	case id >= 200000 && id <= InternalLivewire:
		return false, false // body processor selection or built-in exception, not a finding
	case id >= crsMin && id <= crsMax && inst.Config.CRS:
		m.Source = "crs"
		// Only CRS detection rules count; the evaluation and
		// correlation rules (949/959/980) and initialisation rules
		// (901-905) carry no points of their own.
		if id >= 910000 && id < 949000 {
			m.Points = severityPoints[md.Severity()]
			a.CRSAnomaly += m.Points
		}
	case inst.Hub[id] != nil:
		inst.fileHub(a, m, scan)
		return false, true
	default:
		m.Source = "local"
		m.Exception = inst.LocalException[id]
		if inst.LocalBlocking[id] {
			a.LocalBlock = true
		}
	}
	// Flow control (paranoia skips, initialisation) is not a finding: a CRS
	// rule without points says nothing unless it is named (949+) and has a
	// message.
	finding = m.Source != "crs" || m.Points != 0 || (id >= 949000 && m.Msg != "")
	return finding, false
}

// record files a finding in scan: it is no longer seen anew, counts its id
// unless it is a gateway match, and may carry the top message.
func (s *matchScan) record(a *Analysis, m *Match) {
	s.seen[m.ID] = true
	a.Matches = append(a.Matches, *m)
	if m.Source != SourceInternal {
		a.MatchedIDs = append(a.MatchedIDs, m.ID)
	}
	if s.best < 0 || m.Points > a.Matches[s.best].Points {
		s.best = len(a.Matches) - 1
	}
}

// fileHub files a hub match. FEAT-02: a hub match is a finding of its own kind.
// No points, no Score, no MatchedIDs, no LocalBlock; the gate decides per
// rule. Several groups of one hub rule count once.
func (inst *Instance) fileHub(a *Analysis, m *Match, scan *matchScan) {
	hr := inst.Hub[m.ID]
	scan.seen[m.ID] = true
	if hr == nil || scan.hubSeen[hr.BaseID] {
		return
	}
	if scan.hubSeen == nil {
		scan.hubSeen = map[int]bool{}
	}
	scan.hubSeen[hr.BaseID] = true
	m.Source, m.Hub = SourceCrowdsec, hr
	a.Matches = append(a.Matches, *m)
	a.HasHub = true
}

// pickTop sets TopMsg and Category from the match at best; without one, a hub
// match alone still names its message (no category).
func (a *Analysis) pickTop(best int, any bool) {
	if best >= 0 {
		a.TopMsg = a.Matches[best].Msg
		a.Category = category(a.Matches[best])
		return
	}
	if a.HasHub && any {
		a.TopMsg = a.Matches[0].Msg
	}
}

// Without takes the matches of the repositories crs and local out of the
// analysis, as if their rules were not loaded: a website has the repository
// off (FEAT-02, FEAT-04, contracts/website-scope.md section 4). Points, score, matched
// ids, top message and category are what the matches that stay give.
func (a *Analysis) Without(crs, local bool) {
	if !crs && !local {
		return
	}
	kept := a.Matches[:0]
	for _, m := range a.Matches {
		if (crs && m.Source == SourceCRS) || (local && m.Source == SourceLocal) {
			continue
		}
		kept = append(kept, m)
	}
	a.Matches = kept
	if crs {
		a.CRSAnomaly, a.CRSBlock, a.CRSInbound = 0, false, false
	}
	if local {
		a.LocalBlock = false
	}
	a.MatchedIDs, a.TopMsg, a.Category = a.MatchedIDs[:0], "", ""
	best := -1
	for i, m := range a.Matches {
		if m.Source == SourceCrowdsec {
			continue
		}
		if m.Source != SourceInternal {
			a.MatchedIDs = append(a.MatchedIDs, m.ID)
		}
		if best < 0 || m.Points > a.Matches[best].Points {
			best = i
		}
	}
	sort.Ints(a.MatchedIDs)
	a.pickTop(best, len(a.Matches) > 0)
	a.Score = a.score()
}

// score is 0..100: 40 is exactly the CRS blocking threshold, so "score >=
// 40" means "CRS would block".
func (a *Analysis) score() int {
	s := 0
	if a.Threshold > 0 {
		s = a.CRSAnomaly * 40 / a.Threshold
	}
	if a.LocalBlock && s < 40 {
		s = 40
	}
	if s > 100 {
		s = 100
	}
	return s
}

var catClean = regexp.MustCompile(`[^a-z0-9-]+`)

func category(m Match) string {
	if m.Source == "local" {
		return "local-rule"
	}
	for _, t := range m.Tags {
		t = strings.ToLower(t)
		if c, ok := strings.CutPrefix(t, "attack-"); ok {
			c = catClean.ReplaceAllString(c, "-")
			c = strings.Trim(c, "-")
			if c != "" && len(c) <= 48 && NoLeak(c) {
				return c
			}
		}
	}
	return "anomaly"
}
