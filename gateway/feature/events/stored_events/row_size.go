package stored_events

import (
	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What a row costs, and how much it is worth: the size cap of schild.db deletes by that
// (store/capacity.go).

// The overheads approximate what SQLite stores per row beyond the column
// bytes counted by the writer estimates: record headers, integer columns,
// rowids in the table and in every index.
const (
	eventOverhead    = 160
	incidentOverhead = 64
)

// class returns the class code of an event row. Behaviour and
// rate-limit events store their action in the outcome column.
func (e *EventRow) class() int {
	return store.ClassCode(storage.ClassOfEvent(e.Type, e.Outcome, e.Outcome, e.Sampled))
}

// bytes estimates what one event row costs in schild.db: its column
// bytes and the keys of its indexes.
func (e *EventRow) bytes() int64 {
	ik := int64(len(clientip.KeyOf(e.IP)))
	rules := int64(len(store.JoinList(e.Rules)))
	n := int64(len(e.ID)+len(e.Type)+len(e.IP)+len(e.Country)+len(e.Method)+len(e.Host)+len(e.Path)+len(e.Outcome)+
		len(e.Incident.String())+len(e.Session)+len(e.UA)+len(e.Summary)+len(e.Body)+len(e.Site)) + ik + rules
	// Index keys: id, type, outcome, country, session, incident, ip_key
	// twice, site three times.
	n += int64(len(e.ID)+len(e.Type)+len(e.Outcome)+len(e.Country)+len(e.Session)+len(e.Incident.String())+3*len(e.Site)) + 2*ik
	return n + eventOverhead
}

func (in *Incident) bytes() int64 {
	sources, _ := in.Sources.Value()
	return int64(2*len(in.Incident.String())+len(in.EventID)+2*len(in.IP)+len(in.Status)+len(in.Reason)+len(sources.(string))+2*len(in.Site)) + incidentOverhead
}
