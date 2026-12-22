package export

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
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

// FromRequestEntry converts a local request ring entry into an export Record.
func FromRequestEntry(node, ipMode string, e *reqring.Entry) Record {
	var method string
	if int(e.Method) < len(reqring.Methods) {
		method = reqring.Methods[e.Method]
	}
	var outcome string
	if int(e.Outcome) < len(cr.Outcomes) {
		outcome = cr.Outcomes[e.Outcome]
	}
	var country string
	if e.Country[0] != 0 && e.Country[1] != 0 {
		country = string(e.Country[:])
	}
	var rules []string
	if e.NRules > 0 {
		n := int(e.NRules)
		if n > len(e.Rules) {
			n = len(e.Rules)
		}
		rules = make([]string, n)
		copy(rules, e.Rules[:n])
	}
	var ipStr string
	if e.Client.IsValid() {
		ipStr = FormatAddr(e.Client, ipMode)
	}
	path := redact.Path(e.RawPath)
	host := strings.ToLower(strings.TrimRight(strings.TrimSpace(e.Host), "."))
	ua := redact.UserAgent(e.UA)
	summary := fmt.Sprintf("%s %s %d %s", method, path, e.Status, outcome)
	return Record{
		Time:         time.UnixMilli(e.T).UTC().Format(time.RFC3339Nano),
		TimeUnixNano: time.UnixMilli(e.T).UTC().UnixNano(),
		Node:         node,
		Stream:       StreamRequest,
		Site:         e.Site,
		Type:         StreamRequest,
		ShortType:    StreamRequest,
		ID:           e.EventID,
		IP:           ipStr,
		Country:      country,
		ASN:          e.ASN,
		Method:       method,
		Host:         host,
		Path:         path,
		Status:       int(e.Status),
		Score:        int(e.Score),
		Outcome:      outcome,
		Rules:        rules,
		UA:           ua,
		BytesOut:     e.BytesOut,
		Summary:      summary,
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
