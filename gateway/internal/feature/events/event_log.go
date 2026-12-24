package events

import (
	"context"
	"encoding/json"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// EventLog takes the events of this gateway and stores them in the background. All methods may
// be called at any time, also by a module of a config that a reload has replaced.
type EventLog interface {
	// Emit queues an event with the data of the type typ, and returns its id. It never waits:
	// when the queue is full, the event is dropped and counted.
	Emit(typ string, t time.Time, data any, idx Index) string
	// EmitWithID is Emit for an event whose id somebody knows already. "" is a new one.
	EmitWithID(id, typ string, t time.Time, data any, idx Index) string

	// Subscribe returns a channel that gets a value after new events are stored, for a live
	// stream. Several batches may give one value. end gives the channel back.
	Subscribe() (changed <-chan struct{}, end func())
	// NotifySubscribers wakes the live streams, for who has stored an event by itself.
	NotifySubscribers()

	// DrawIncident returns the number of the incident of a request that was blocked at that
	// time. Requests with the same key share one number for a minute (ADR-0011). joined says
	// that the request has the number of one before it: it is counted there already, and its
	// incident must not be queued.
	DrawIncident(key IncidentKey, at time.Time) (number string, joined bool)
	// QueueIncident has an incident stored in the background and never waits, as Emit. key is
	// that of DrawIncident, or the zero value for an incident that shares its number with none.
	QueueIncident(incident *stored_events.Incident, key IncidentKey)
	// FlushIncidents stores the incidents in the queue, until ctx ends: for an answer that
	// shows one.
	FlushIncidents(ctx context.Context)

	// Ingest stores events another gateway of the group wrote (ADR-0010) and shows them to
	// the live streams. An event this gateway holds already stays as it is.
	Ingest(ctx context.Context, rows []*stored_events.EventRow) error

	// Queue is how many events wait, and how many may.
	Queue() (used, capacity int)
	// Dropped is how many events were lost since the start.
	Dropped() int64
	// LastDropped is when the last one was lost, zero for never since the start.
	LastDropped() time.Time
}

// IncidentKey says which blocked requests are one incident: those of one client (an IPv4
// address, a /64 of IPv6) with one rule key (storage.RuleKey).
type IncidentKey struct{ Client, Rule string }

// NoEventLog is the event log of a build without this module: nothing is written down.
var NoEventLog EventLog = noEventLog{}

// Index carries the columns used for filtering.
type Index struct {
	IP       string
	Country  string
	ASN      uint32
	Method   string
	Host     string
	Path     string
	Status   int
	Score    int
	Outcome  string
	Rules    []string
	Incident string
	Session  string
	UA       string
	Summary  string
	// Site is the website id; empty: the event log resolves it from Host (v0.5, FEAT-04).
	Site string
}

// RequestData is the data of a request event with checked_paths (FEAT-11, FEAT-13
// amendment 2026-10-29: a request schild evaluated more than once lists
// the paths it inspected, 2..4 items). events.Request does not carry the
// field yet.
type RequestData struct {
	events.Request
	CheckedPaths []string `json:"checked_paths,omitempty"`
}

// Source is the CloudEvents source of the events of a gateway, by its name in them
// (cluster.Identity.NameInEvents).
func Source(nodeName string) string { return "schild://" + nodeName }

// RowOf returns the stored form of ev with the index columns of idx (for
// writers outside the queue, e.g. `schild dashboard reset-password`).
// t is the time ev was built for (events.New).
func RowOf(ev *events.Event, t time.Time, idx Index) (*stored_events.EventRow, error) {
	body, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return &stored_events.EventRow{ID: ev.ID, Time: t.UTC(), Type: ev.Type, IP: idx.IP, Country: idx.Country, ASN: idx.ASN, Method: idx.Method,
		Host: idx.Host, Path: idx.Path, Status: idx.Status, Score: idx.Score, Outcome: idx.Outcome, Rules: idx.Rules,
		Incident: idx.Incident, Session: idx.Session, UA: idx.UA, Summary: idx.Summary, Body: body, Site: idx.Site}, nil
}

type noEventLog struct{}

func (l noEventLog) Emit(typ string, t time.Time, data any, idx Index) string {
	return l.EmitWithID("", typ, t, data, idx)
}

func (noEventLog) EmitWithID(id, _ string, _ time.Time, _ any, _ Index) string {
	if id == "" {
		return msg.NewID()
	}
	return id
}

func (noEventLog) Subscribe() (changed <-chan struct{}, end func()) { return nil, func() {} }

func (noEventLog) NotifySubscribers() {}

func (noEventLog) DrawIncident(IncidentKey, time.Time) (number string, joined bool) {
	return events.NewIncident(), false
}

func (noEventLog) QueueIncident(*stored_events.Incident, IncidentKey) {}

func (noEventLog) FlushIncidents(context.Context) {}

func (noEventLog) Ingest(context.Context, []*stored_events.EventRow) error { return nil }

func (noEventLog) Queue() (used, capacity int) { return 0, 0 }

func (noEventLog) Dropped() int64 { return 0 }

func (noEventLog) LastDropped() time.Time { return time.Time{} }
