package impl

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// The values of record.Stream.
const (
	streamEvent   = "event"
	streamRequest = "request"
)

// record is one event or one request. NATS gets it as this JSON, OTLP as
// attributes of a log record.
type record struct {
	Time         string   `json:"time"`
	TimeUnixNano int64    `json:"-"`
	Node         string   `json:"node"`
	Stream       string   `json:"stream"`
	Site         string   `json:"site,omitempty"`
	Type         string   `json:"type"`
	ShortType    string   `json:"-"`
	ID           string   `json:"id,omitempty"`
	IP           string   `json:"ip,omitempty"`
	Country      string   `json:"country,omitempty"`
	ASN          uint32   `json:"asn,omitempty"`
	Method       string   `json:"method,omitempty"`
	Host         string   `json:"host,omitempty"`
	Path         string   `json:"path,omitempty"`
	Status       int      `json:"status,omitempty"`
	Score        int      `json:"score,omitempty"`
	Outcome      string   `json:"outcome,omitempty"`
	Rules        []string `json:"rules,omitempty"`
	Incident     string   `json:"incident,omitempty"`
	UA           string   `json:"ua,omitempty"`
	BytesOut     uint32   `json:"bytes_out,omitempty"`
	Summary      string   `json:"summary,omitempty"`
}

func recordOfEvent(node, ipMode string, r *store.EventRow) record {
	rules := r.Rules
	if len(rules) > 0 {
		rules = append([]string(nil), rules...)
	}
	summary := r.Summary
	if summary == "" {
		summary = fmt.Sprintf("%s %s %s (%s)", r.Type, r.Method, r.Path, r.Outcome)
	}
	return record{
		Time:         r.Time.UTC().Format(time.RFC3339Nano),
		TimeUnixNano: r.Time.UTC().UnixNano(),
		Node:         node,
		Stream:       streamEvent,
		Site:         r.Site,
		Type:         r.Type,
		ShortType:    shortEventType(r.Type),
		ID:           r.ID,
		IP:           formatIP(r.IP, ipMode),
		Country:      r.Country,
		ASN:          r.ASN,
		Method:       r.Method,
		Host:         r.Host,
		Path:         r.Path,
		Status:       r.Status,
		Score:        r.Score,
		Outcome:      r.Outcome,
		Rules:        rules,
		Incident:     r.Incident,
		UA:           r.UA,
		Summary:      summary,
	}
}

// recordOfRequest takes tokens and e-mail addresses out of the path, and cuts the
// user agent to 1024 bytes.
func recordOfRequest(node, ipMode string, r monitoring.ServedRequest) record {
	path := redact.Path(r.RawPath)
	t := r.Time.UTC()
	return record{
		Time:         t.Format(time.RFC3339Nano),
		TimeUnixNano: t.UnixNano(),
		Node:         node,
		Stream:       streamRequest,
		Site:         r.Site,
		Type:         streamRequest,
		ShortType:    streamRequest,
		ID:           r.EventID,
		IP:           formatAddr(r.Client, ipMode),
		Country:      r.Country,
		ASN:          r.ASN,
		Method:       r.Method,
		Host:         strings.ToLower(strings.TrimRight(strings.TrimSpace(r.Host), ".")),
		Path:         path,
		Status:       r.Status,
		Score:        r.Score,
		Outcome:      r.Outcome,
		Rules:        r.Rules,
		UA:           redact.UserAgent(r.UA),
		BytesOut:     r.BytesOut,
		Summary:      fmt.Sprintf("%s %s %d %s", r.Method, path, r.Status, r.Outcome),
	}
}

func formatIP(raw, mode string) string {
	if raw == "" || mode == config.ExportIPNone {
		return ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		if mode == config.ExportIPFull {
			return raw
		}
		return ""
	}
	return formatAddr(addr, mode)
}

// formatAddr returns the address as ip_mode wants it:
//
//   - truncated (default): the network, /24 for IPv4 and /48 for IPv6
//   - full: the address
//   - none: ""
func formatAddr(addr netip.Addr, mode string) string {
	if !addr.IsValid() || mode == config.ExportIPNone {
		return ""
	}
	addr = addr.Unmap()
	if mode == config.ExportIPFull {
		return addr.String()
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.Masked().String()
}

// shortEventType makes the end of a NATS subject from an event type
// (e.g. request.blocked from schild.request.blocked.v1).
func shortEventType(evType string) string {
	s := strings.TrimPrefix(evType, "schild.")
	if idx := strings.LastIndex(s, ".v"); idx > 0 {
		suffix := s[idx+2:]
		allDigits := len(suffix) > 0
		for i := 0; i < len(suffix); i++ {
			if suffix[i] < '0' || suffix[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			s = s[:idx]
		}
	}
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
