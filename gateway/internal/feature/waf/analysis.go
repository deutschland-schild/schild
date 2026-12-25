package waf

import (
	"regexp"
	"sort"
	"strings"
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

var noLeakRe = []*regexp.Regexp{
	regexp.MustCompile(`[0-9]{1,3}[._/-][0-9]{1,3}[._/-][0-9]{1,3}[._/-][0-9]{1,3}`),
	regexp.MustCompile(`[0-9]{7,}`),
	regexp.MustCompile(`[0-9a-f]{8,}`),
	regexp.MustCompile(`[0-9a-f]{1,4}([._/-][0-9a-f]{0,4}){4,}`),
}

// NoLeak mirrors common.schema.json#/$defs/noLeak.
func NoLeak(s string) bool {
	for _, re := range noLeakRe {
		if re.MatchString(s) {
			return false
		}
	}
	return true
}

// Sum sets TopMsg, Category and Score from the matches; best is the index of
// the one with the most points, -1 without a finding.
func (a *Analysis) Sum(best int) {
	a.pickTop(best, len(a.Matches) > 0)
	a.Score = a.score()
}

// pickTop sets TopMsg and Category from the match at best; without one, a hub
// match alone still names its message (no category).
func (a *Analysis) pickTop(best int, any bool) {
	if best >= 0 {
		a.TopMsg = a.Matches[best].Msg
		a.Category = a.Matches[best].category()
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
	a.Sum(best)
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

var notInCategoryRe = regexp.MustCompile(`[^a-z0-9-]+`)

func (m Match) category() string {
	if m.Source == "local" {
		return "local-rule"
	}
	for _, t := range m.Tags {
		t = strings.ToLower(t)
		if c, ok := strings.CutPrefix(t, "attack-"); ok {
			c = notInCategoryRe.ReplaceAllString(c, "-")
			c = strings.Trim(c, "-")
			if c != "" && len(c) <= 48 && NoLeak(c) {
				return c
			}
		}
	}
	return "anomaly"
}
