package impl

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/sink"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

func recordOfEvent(gatewayNodeID, ipMode string, r *store.EventRow) sink.ExportRecord {
	rules := r.Rules
	if len(rules) > 0 {
		rules = append([]string(nil), rules...)
	}
	summary := r.Summary
	if summary == "" {
		summary = fmt.Sprintf("%s %s %s (%s)", r.Type, r.Method, r.Path, r.Outcome)
	}
	return sink.ExportRecord{
		Time:         r.Time.UTC().Format(time.RFC3339Nano),
		TimeUnixNano: r.Time.UTC().UnixNano(),
		Node:         gatewayNodeID,
		Stream:       sink.StreamEvent,
		Site:         r.Site,
		Type:         r.Type,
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
func recordOfRequest(gatewayNodeID, ipMode string, r monitoring.ServedRequest) sink.ExportRecord {
	path := redact.Path(r.RawPath)
	t := r.Time.UTC()
	return sink.ExportRecord{
		Time:         t.Format(time.RFC3339Nano),
		TimeUnixNano: t.UnixNano(),
		Node:         gatewayNodeID,
		Stream:       sink.StreamRequest,
		Site:         r.Site,
		Type:         sink.StreamRequest,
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
