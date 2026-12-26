package internal

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// breakdown is the answer of getBreakdown.
type breakdown struct {
	Website     string `json:"website"`
	GeneratedAt string `json:"generated_at"`
	From        string `json:"from"`
	To          string `json:"to"`
	DataFromCut bool   `json:"data_from_cut"`
	List        List   `json:"list"`
}

// breakdownDims are the lists of getBreakdown: the same list.
var breakdownDims = filterDims

func (s *IntegrationAPIService) getBreakdown(w http.ResponseWriter, r *http.Request) {
	session := callerOf(r).session
	now := s.now()
	q := r.URL.Query()
	by := q.Get("by")
	if !slices.Contains(breakdownDims, by) {
		writeInvalidParameter(w, "by", "one of "+strings.Join(breakdownDims, ", "))
		return
	}
	top := 50
	if v := q.Get("top"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeInvalidParameter(w, "top", "1 to 100")
			return
		}
		top = n
	}
	filters, ok := s.parseFilters(w, r)
	if !ok {
		return
	}
	from, to, cut, ok := s.parseRange(w, r, now)
	if !ok || s.refuseWithoutMonitoring(w) {
		return
	}
	nodes := s.monitoringNumbers
	b, err := nodes.Breakdown(by, from, to, session.Website, filters, top, now)
	if err != nil {
		s.writeQueryProblem(w, err)
		return
	}
	l := List{By: by, Exact: b.Exact, Partial: b.Partial, Items: []ListEntry{}, Total: Counts(b.Total), Other: Counts(b.Other), Filtered: len(filters) > 0}
	l.Items = listEntries(b.Items, by)
	writeJSON(w, breakdown{Website: session.Website, GeneratedAt: formatTime(now), From: formatTime(from), To: formatTime(to), DataFromCut: cut, List: l})
}
