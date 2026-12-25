package engine

import (
	"regexp"
	"sort"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// matchScan is the running state of one Analyze pass: the ids already filed
// (a rule once, however many of its groups matched) and the index of the
// match that currently carries the most points.
type matchScan struct {
	seen    map[int]bool
	hubSeen map[int]bool
	best    int // -1: no finding yet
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

var locationVariables = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true, "ARGS_NAMES": true, "ARGS_GET_NAMES": true, "ARGS_POST_NAMES": true,
	"REQUEST_URI": true, "REQUEST_FILENAME": true, "REQUEST_BASENAME": true,
	"QUERY_STRING": true, "REQUEST_BODY": true, "REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true, "REQUEST_HEADERS": true,
	"REQUEST_HEADERS_NAMES": true, "FILES": true, "FILES_NAMES": true,
}

var argumentKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func location(md types.MatchData) (string, int) {
	if md == nil {
		return "", 0
	}
	name := md.Variable().Name()
	if name == "ARGS_GET_NAMES" || name == "ARGS_POST_NAMES" {
		name = "ARGS_NAMES"
	}
	if !locationVariables[name] {
		return "", len(md.Value())
	}
	loc := name
	if k := md.Key(); k != "" && argumentKeyRe.MatchString(k) && waf.NoLeak(k) {
		loc += ":" + k
	}
	if !waf.NoLeak(loc) {
		loc = name
	}
	return loc, len(md.Value())
}

// Analyze classifies the matched rules of a finished transaction.
func (inst *Instance) Analyze(mrs []types.MatchedRule) *waf.Analysis {
	a := &waf.Analysis{Threshold: inst.Config.AnomalyThreshold}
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
	a.Sum(scan.best)
	return a
}

// analyzeMatch classifies one matched rule and files it unless its kind is
// flow control (body processor selection, built-in exception, CRS paranoia
// skips and initialisation).
func (inst *Instance) analyzeMatch(a *waf.Analysis, mr types.MatchedRule, md types.RuleMetadata, scan *matchScan) {
	id := md.ID()
	m := waf.Match{ID: id, Msg: mr.Message(), Severity: severityName(md.Severity()), Tags: md.Tags(), Disruptive: mr.Disruptive()}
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
func (inst *Instance) classify(a *waf.Analysis, m *waf.Match, md types.RuleMetadata, scan *matchScan) (finding, hub bool) {
	id := md.ID()
	switch {
	case id == internalBodyError || id == internalMultipartError || id == internalURIParseError:
		m.Source = waf.SourceInternal
		a.BodyError = true
	case id == internalArgsLimitGet || id == internalArgsLimitPost:
		m.Source = waf.SourceInternal
		a.ArgsLimit = true
	case id >= 200000 && id <= internalLivewire:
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
func (s *matchScan) record(a *waf.Analysis, m *waf.Match) {
	s.seen[m.ID] = true
	a.Matches = append(a.Matches, *m)
	if m.Source != waf.SourceInternal {
		a.MatchedIDs = append(a.MatchedIDs, m.ID)
	}
	if s.best < 0 || m.Points > a.Matches[s.best].Points {
		s.best = len(a.Matches) - 1
	}
}

// fileHub files a hub match. FEAT-02: a hub match is a finding of its own kind.
// No points, no Score, no MatchedIDs, no LocalBlock; the gate decides per
// rule. Several groups of one hub rule count once.
func (inst *Instance) fileHub(a *waf.Analysis, m *waf.Match, scan *matchScan) {
	hr := inst.Hub[m.ID]
	scan.seen[m.ID] = true
	if hr == nil || scan.hubSeen[hr.BaseID] {
		return
	}
	if scan.hubSeen == nil {
		scan.hubSeen = map[int]bool{}
	}
	scan.hubSeen[hr.BaseID] = true
	m.Source, m.Hub = waf.SourceCrowdsec, hr
	a.Matches = append(a.Matches, *m)
	a.HasHub = true
}
