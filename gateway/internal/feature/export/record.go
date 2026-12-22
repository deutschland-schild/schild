package export

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// Stream names carried in Record.Stream.
const (
	StreamEvent   = "event"
	StreamRequest = "request"
)

// Record is the flat JSON payload exported to NATS and mapped to OTLP logRecords.
type Record struct {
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

// FromEventRow converts a local eventlog row into an export Record.
func FromEventRow(node, ipMode string, r *store.EventRow) Record {
	rules := r.Rules
	if len(rules) > 0 {
		rules = append([]string(nil), rules...)
	}
	summary := r.Summary
	if summary == "" {
		summary = fmt.Sprintf("%s %s %s (%s)", r.Type, r.Method, r.Path, r.Outcome)
	}
	return Record{
		Time:         r.Time.UTC().Format(time.RFC3339Nano),
		TimeUnixNano: r.Time.UTC().UnixNano(),
		Node:         node,
		Stream:       StreamEvent,
		Site:         r.Site,
		Type:         r.Type,
		ShortType:    ShortEventType(r.Type),
		ID:           r.ID,
		IP:           FormatIP(r.IP, ipMode),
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

// FromRequest converts a served request into an export Record.
func FromRequest(node, ipMode string, r modules.ServedRequest) Record {
	path := redact.Path(r.RawPath)
	t := r.Time.UTC()
	return Record{
		Time:         t.Format(time.RFC3339Nano),
		TimeUnixNano: t.UnixNano(),
		Node:         node,
		Stream:       StreamRequest,
		Site:         r.Site,
		Type:         StreamRequest,
		ShortType:    StreamRequest,
		ID:           r.EventID,
		IP:           FormatAddr(r.Client, ipMode),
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

// FormatIP applies ip_mode (truncated, full, none) to a string IP address.
func FormatIP(raw, mode string) string {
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
	return FormatAddr(addr, mode)
}

// FormatAddr applies ip_mode (truncated, full, none) to a parsed netip.Addr.
func FormatAddr(addr netip.Addr, mode string) string {
	if !addr.IsValid() || mode == config.ExportIPNone {
		return ""
	}
	addr = addr.Unmap()
	if mode == config.ExportIPFull {
		return addr.String()
	}
	// Default: truncated (/24 for IPv4, /48 for IPv6).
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

// ShortEventType turns a CloudEvents type like "schild.request.blocked.v1"
// into a clean NATS subject suffix like "request.blocked".
func ShortEventType(evType string) string {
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
