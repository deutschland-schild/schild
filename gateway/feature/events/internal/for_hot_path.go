package internal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/events"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// maxEventRules is what the schema of the events allows.
const maxEventRules = 128

var protocols = map[string]string{"HTTP/1.0": "http/1.0", "HTTP/1.1": "http/1.1", "HTTP/2.0": "h2", "HTTP/3.0": "h3"}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// FinishedStage counts a request in the summary of its hour, and writes its event and the
// incident of one that drew a number. It is the same through every reload.
func (s *EventsService) FinishedStage() hot_path.FinishedStage { return s.EventsState }

func (s *EventsState) Finished(request hot_path.FinishedRequest) {
	if request.SuppressedByQuietAllowlist() {
		return
	}
	s.summaries.countFinished(&request)
	s.Log.Finished(request)
}

// Finished only fills the queues. The hot path has decided whether there is an event.
func (l *Log) Finished(request hot_path.FinishedRequest) {
	if request.SuppressedByQuietAllowlist() {
		return
	}
	if request.DrewIncident() {
		l.queueIncidentOf(&request)
	}
	if request.Logged {
		l.emitRequest(&request)
	}
}

func (l *Log) queueIncidentOf(request *hot_path.FinishedRequest) {
	reason := ""
	if request.LimitCode != "" {
		reason = "limit " + request.LimitCode
	} else {
		reason = request.WAFTopMessage
		if ids := request.WAFBlockingRules; len(ids) > 0 {
			reason = strings.Join(ids, ", ") + " " + reason
		}
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	ip := ""
	if request.Facts.Client.IsValid() {
		ip = request.Facts.Client.String()
	}
	l.QueueIncident(&stored_events.Incident{Incident: request.Incident, EventID: request.Facts.EventID, Time: request.Facts.Start.UTC(), IP: ip, Status: "blocked",
		Reason: redact.Text(reason), Sources: request.Sources, Host: request.Request.Host})
}

// emitRequest writes the event of the request (contract events.Request).
func (l *Log) emitRequest(request *hot_path.FinishedRequest) {
	r, facts := request.Request, &request.Facts
	ip := ""
	if facts.Client.IsValid() {
		ip = facts.Client.String()
	}
	method := strings.ToUpper(r.Method)
	if !methodRe.MatchString(method) {
		method = "OTHER"
	}
	host := r.Host
	if len(host) > 253 {
		host = host[:253]
	}
	path := redact.Path(r.URL.EscapedPath())
	ua := redact.UserAgent(r.UserAgent())
	session := l.session(facts.Client, r.UserAgent(), facts.Start)
	data := events.Request{
		RequestID: facts.RequestID, Incident: request.Incident,
		Client: events.Client{IP: ip, Port: facts.ClientPort, Attribution: facts.ClientAttribution, Allowlisted: facts.FromOwnAddress(),
			Geo: events.Geo{Country: facts.Geo.Country, City: trim(facts.Geo.City, 128), ASN: facts.Geo.ASN, ASOrg: trim(facts.Geo.ASOrg, 256), NetClass: facts.Geo.NetClass}},
		Method: method, Host: host, Path: path, Query: redact.Query(r.URL.RawQuery), Protocol: protocols[r.Proto],
		Status: request.Status, UserAgent: ua, SessionID: session, Rules: []events.MatchedRule{}, Score: request.WAFScore, Outcome: request.Outcome, Mode: facts.Mode,
		DurationMS: round3(float64(request.Duration) / float64(time.Millisecond)), WAFMS: round3(float64(request.WAFDuration) / float64(time.Millisecond)),
		Sampled: request.Sampled,
	}
	if facts.ClientPort <= 0 || facts.ClientAttribution != clientip.TCPPeer {
		data.Client.Port = 0
	}
	if data.Status < 100 || data.Status > 599 {
		data.Status = 502
	}
	if request.Outcome == decide.WouldBlock {
		data.WouldBlockReason = request.WouldBlockReason
	}
	if n := min(len(request.WAFFindings), maxEventRules); n > 0 {
		data.Rules = request.WAFFindings[:n]
	}
	typ := events.RequestEvaluated
	if request.Outcome == decide.Blocked && !request.Incident.IsZero() {
		typ = events.RequestBlocked
	}
	summary := ""
	if request.LimitCode != "" {
		summary = "hard limit " + request.LimitCode
	} else if request.Answered && len(request.Sources) > 0 {
		summary = request.Sources[0].String()
	}
	var body any = data
	if len(request.CheckedPaths) > 0 {
		body = event_log.RequestData{Request: data, CheckedPaths: request.CheckedPaths}
	}
	l.EmitWithID(facts.EventID, typ, facts.Start, body, event_log.Index{
		IP: ip, Country: facts.Geo.Country, ASN: facts.Geo.ASN, Method: method, Host: host, Path: path, Status: data.Status, Score: data.Score,
		Outcome: request.Outcome, Rules: request.WAFRuleKeys, Incident: request.Incident, Session: session, UA: ua, Summary: summary,
	})
}

// session derives a local, daily pseudonymous session id from address and
// user agent (local only, never sent).
func (l *Log) session(ip netip.Addr, ua string, t time.Time) string {
	if !ip.IsValid() {
		return ""
	}
	m := hmac.New(sha256.New, l.sessionKey)
	m.Write([]byte(ip.String()))
	m.Write([]byte{0})
	m.Write([]byte(ua))
	m.Write([]byte{0})
	m.Write([]byte(t.UTC().Format("2006-01-02")))
	return "s_" + hex.EncodeToString(m.Sum(nil))[:16]
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func round3(v float64) float64 {
	if v < 0 || math.IsNaN(v) {
		return 0
	}
	return math.Round(v*1000) / 1000
}
