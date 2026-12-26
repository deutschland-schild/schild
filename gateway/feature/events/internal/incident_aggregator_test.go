package internal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/storage"
)

// pending stays bounded while the writer does not run (security review
// 2.4): hits beyond the bound are counted as dropped, the number holds.
func TestAggregatePendingBounded(t *testing.T) {
	a := newAggregator(2)
	n := 0
	draw := func() decisions.Incident { n++; return decisions.IncidentOfRecord(fmt.Sprintf("incident-%d", n)) }
	for _, c := range []string{"a", "b"} {
		a.assign(incidentKey{client: c}, 0, draw)
		if _, joined := a.assign(incidentKey{client: c}, 1, draw); !joined {
			t.Fatal("second hit did not join")
		}
	}
	if len(a.pending) != 2 {
		t.Fatalf("pending %d", len(a.pending))
	}
	// Every minute opens new aggregates; without a flush nothing leaves.
	id, _ := a.assign(incidentKey{client: "x"}, 60000, draw)
	got, joined := a.assign(incidentKey{client: "x"}, 60001, draw)
	if !joined || got != id {
		t.Fatalf("number changed: %s %s", id, got)
	}
	if len(a.pending) != 2 || a.dropped.Load() != 1 {
		t.Fatalf("pending %d, dropped %d", len(a.pending), a.dropped.Load())
	}
	// Hits whose row never appears count as dropped too (one hit each here).
	hits, tries := a.take()
	for range aggMaxTries {
		a.retry(hits, tries)
		hits, tries = a.take()
	}
	if len(a.pending) != 0 || a.dropped.Load() != 3 {
		t.Fatalf("pending %d, dropped %d", len(a.pending), a.dropped.Load())
	}
}

// The streaming aggregator of the gate gives the results of the
// storage-bounds incident_aggregate vectors (ADR-0011): the numbers on the block
// pages and the rows after folding the pending hits.
func TestIncidentAggregateVectors(t *testing.T) {
	files, _ := filepath.Glob("../../../../contracts/vectors/storage-bounds/valid/*.json")
	n := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Input struct {
				Op       string `json:"op"`
				MaxOpen  int    `json:"max_open"`
				Requests []struct {
					Client string   `json:"client"`
					Rules  []string `json:"rules"`
					Limit  string   `json:"limit"`
					T      int64    `json:"t"`
					Draw   string   `json:"draw"`
				} `json:"requests"`
			} `json:"input_decoded"`
			Expect struct {
				Result storage.AggregateResult `json:"result"`
			} `json:"expect"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(f, err)
		}
		if v.Input.Op != "incident_aggregate" {
			continue
		}
		n++
		t.Run(filepath.Base(f), func(t *testing.T) {
			a := newAggregator(v.Input.MaxOpen)
			rows := map[string]*storage.Aggregated{}
			var numbers []string
			for _, r := range v.Input.Requests {
				k := incidentKey{client: r.Client, rule: storage.RuleKey(r.Rules, r.Limit)}
				id, joined := a.assign(k, r.T, func() decisions.Incident { return decisions.IncidentOfRecord(r.Draw) })
				numbers = append(numbers, id.String())
				if !joined {
					if rows[id.String()] != nil {
						t.Fatalf("number %s drawn twice", id)
					}
					rows[id.String()] = &storage.Aggregated{Incident: id.String(), Client: r.Client, RuleKey: k.rule, MinuteMS: r.T - r.T%60000, Count: 1, FirstMS: r.T, LastMS: r.T}
				}
			}
			hits, _ := a.take()
			for _, h := range hits {
				x := rows[h.Incident.String()]
				x.Count += h.Count
				x.FirstMS, x.LastMS = min(x.FirstMS, h.FirstMS), max(x.LastMS, h.LastMS)
			}
			want := v.Expect.Result
			if strings.Join(numbers, " ") != strings.Join(want.Numbers, " ") {
				t.Fatalf("numbers %v, want %v", numbers, want.Numbers)
			}
			if len(rows) != len(want.Incidents) {
				t.Fatalf("%d incidents, want %d", len(rows), len(want.Incidents))
			}
			for _, w := range want.Incidents {
				if got := rows[w.Incident]; got == nil || *got != w {
					t.Fatalf("incident %s: %+v, want %+v", w.Incident, got, w)
				}
			}
		})
	}
	if n < 7 {
		t.Fatalf("%d incident_aggregate vectors, want at least 7 (021-027)", n)
	}
}

// A hit whose row is missing is retried and dropped after aggMaxTries.
func TestIncidentAggregateRetry(t *testing.T) {
	a := newAggregator(storage.MaxOpenAggregates)
	k := incidentKey{client: "c1", rule: "942100"}
	id, _ := a.assign(k, 1000, func() decisions.Incident { return decisions.IncidentOfRecord("K7QM-4XWD") })
	if got, joined := a.assign(k, 2000, nil); got != id || !joined {
		t.Fatal("join")
	}
	for i := 0; i < aggMaxTries; i++ {
		hits, tries := a.take()
		if len(hits) != 1 || hits[0].Count != 1 {
			t.Fatalf("try %d: %+v", i, hits)
		}
		a.retry(hits, tries)
	}
	if hits, _ := a.take(); len(hits) != 0 {
		t.Fatalf("hits kept after %d tries", aggMaxTries)
	}
	// forget closes the aggregate: the next request draws a new number.
	a.forget(id)
	if got, joined := a.assign(k, 3000, func() decisions.Incident { return decisions.IncidentOfRecord("A2BC-3DEF") }); got != decisions.IncidentOfRecord("A2BC-3DEF") || joined {
		t.Fatal("forget")
	}
}
