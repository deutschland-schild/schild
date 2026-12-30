package stored_events

import (
	"context"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
)

func TestIncidentAggregateHits(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	t0 := time.Date(2026, 10, 29, 12, 0, 10, 0, time.UTC)
	if err := InsertIncident(ctx, s, &Incident{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), EventID: "00000000-0000-4000-8000-000000000001", Time: t0, IP: "203.0.113.42", Status: "blocked"}); err != nil {
		t.Fatal(err)
	}
	in, err := GetIncident(ctx, s, decisions.IncidentOfRecord("K7QM-4XWD"))
	if err != nil {
		t.Fatal(err)
	}
	if in.Count != 1 || !in.FirstSeen.Equal(t0) || !in.LastSeen.Equal(t0) {
		t.Fatalf("new incident: %+v", in)
	}
	missing, err := AddIncidentHits(ctx, s, []IncidentHits{
		{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), Count: 4, FirstMS: t0.Add(-2 * time.Second).UnixMilli(), LastMS: t0.Add(30 * time.Second).UnixMilli()},
		{Incident: decisions.IncidentOfRecord("A2BC-3DEF"), Count: 1, FirstMS: t0.UnixMilli(), LastMS: t0.UnixMilli()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0].Incident != decisions.IncidentOfRecord("A2BC-3DEF") {
		t.Fatalf("missing = %+v", missing)
	}
	if _, err := AddIncidentHits(ctx, s, []IncidentHits{{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), Count: 2, FirstMS: t0.UnixMilli(), LastMS: t0.Add(10 * time.Second).UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	in, _ = GetIncident(ctx, s, decisions.IncidentOfRecord("K7QM-4XWD"))
	if in.Count != 7 || !in.FirstSeen.Equal(t0.Add(-2*time.Second)) || !in.LastSeen.Equal(t0.Add(30*time.Second)) || !in.Time.Equal(t0) {
		t.Fatalf("aggregated: count %d first %v last %v time %v", in.Count, in.FirstSeen, in.LastSeen, in.Time)
	}
	list, err := IncidentsInRange(ctx, s, t0.Add(-time.Minute), t0.Add(time.Minute), IncidentFilter{}, 0, decisions.Incident{}, 10)
	if err != nil || len(list) != 1 || list[0].Count != 7 {
		t.Fatalf("list: %v %+v", err, list)
	}
}

// A node of a group stores the incident of a block of another node from the
// block's record, before the incident itself arrives: the incident then
// fills in what the record did not say, and an incident this node wrote
// itself keeps its own values.
func TestMergeIncidentFillsARowMadeFromABlock(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 22, 12, 0, 10, 0, time.UTC)
	if err := InsertIncident(ctx, s, &Incident{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), Time: t0, IP: "203.0.113.42", Status: "blocked", Sources: []decisions.Source{decisions.Dashboard}}); err != nil {
		t.Fatal(err)
	}
	full := &Incident{Incident: decisions.IncidentOfRecord("K7QM-4XWD"), EventID: "00000000-0000-4000-8000-000000000001", Time: t0.Add(-time.Second), IP: "203.0.113.42", Status: "blocked",
		Reason: "Manuell gesperrt", Sources: []decisions.Source{decisions.Dashboard}, Site: "shop"}
	if err := MergeIncident(ctx, s, full); err != nil {
		t.Fatal(err)
	}
	in, err := GetIncident(ctx, s, decisions.IncidentOfRecord("K7QM-4XWD"))
	if err != nil {
		t.Fatal(err)
	}
	if in.Reason != "Manuell gesperrt" || in.Site != "shop" || in.EventID != full.EventID || !in.Time.Equal(full.Time) {
		t.Fatalf("the row made from the block was not filled in: %+v", in)
	}
	// Another incident with other values does not rewrite one that is complete.
	other := *full
	other.Reason, other.Site = "anders", "blog"
	if err := MergeIncident(ctx, s, &other); err != nil {
		t.Fatal(err)
	}
	if in, _ = GetIncident(ctx, s, decisions.IncidentOfRecord("K7QM-4XWD")); in.Reason != "Manuell gesperrt" || in.Site != "shop" {
		t.Fatalf("a complete incident was rewritten: %+v", in)
	}
}
