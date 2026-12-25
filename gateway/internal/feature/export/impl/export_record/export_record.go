// Package export_record is the contract between the ExportService and its sinks:
//
//   - ExportRecord: one event or one request, with the fields that leave the gateway
//   - NewFromEvent, NewFromRequest: build it, with the IP address as ip_mode wants it
package export_record

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// ExportRecord is one event or one request. NATS gets it as this JSON, OTLP as
// attributes of a log record.
type ExportRecord struct {
	Time         string             `json:"time"`
	TimeUnixNano int64              `json:"-"`
	Node         string             `json:"node"`
	Stream       string             `json:"stream"`
	Site         string             `json:"site,omitempty"`
	Type         string             `json:"type"`
	ID           string             `json:"id,omitempty"`
	IP           string             `json:"ip,omitempty"`
	Country      string             `json:"country,omitempty"`
	ASN          uint32             `json:"asn,omitempty"`
	Method       string             `json:"method,omitempty"`
	Host         string             `json:"host,omitempty"`
	Path         string             `json:"path,omitempty"`
	Status       int                `json:"status,omitempty"`
	Score        int                `json:"score,omitempty"`
	Outcome      string             `json:"outcome,omitempty"`
	Rules        []string           `json:"rules,omitempty"`
	Incident     decisions.Incident `json:"incident,omitzero"`
	UA           string             `json:"ua,omitempty"`
	BytesOut     uint32             `json:"bytes_out,omitempty"`
	Summary      string             `json:"summary,omitempty"`
}

// The values of ExportRecord.Stream.
const (
	StreamEvent   = "event"
	StreamRequest = "request"
)

func NewFromEvent(gatewayName, ipMode string, event *stored_events.EventRow) ExportRecord {
	rules := event.Rules
	if len(rules) > 0 {
		rules = append([]string(nil), rules...)
	}
	summary := event.Summary
	if summary == "" {
		summary = fmt.Sprintf("%s %s %s (%s)", event.Type, event.Method, event.Path, event.Outcome)
	}
	return ExportRecord{
		Time:         event.Time.UTC().Format(time.RFC3339Nano),
		TimeUnixNano: event.Time.UTC().UnixNano(),
		Node:         gatewayName,
		Stream:       StreamEvent,
		Site:         event.Site,
		Type:         event.Type,
		ID:           event.ID,
		IP:           applyIPModeToText(event.IP, ipMode),
		Country:      event.Country,
		ASN:          event.ASN,
		Method:       event.Method,
		Host:         event.Host,
		Path:         event.Path,
		Status:       event.Status,
		Score:        event.Score,
		Outcome:      event.Outcome,
		Rules:        rules,
		Incident:     event.Incident,
		UA:           event.UA,
		Summary:      summary,
	}
}

// NewFromRequest takes tokens and e-mail addresses out of the path, and cuts the
// user agent to 1024 bytes.
func NewFromRequest(gatewayName, ipMode string, request monitoring.ServedRequest) ExportRecord {
	path := redact.Path(request.RawPath)
	servedAt := request.Time.UTC()
	return ExportRecord{
		Time:         servedAt.Format(time.RFC3339Nano),
		TimeUnixNano: servedAt.UnixNano(),
		Node:         gatewayName,
		Stream:       StreamRequest,
		Site:         request.Site,
		Type:         StreamRequest,
		ID:           request.EventID,
		IP:           applyIPMode(request.Client, ipMode),
		Country:      request.Country,
		ASN:          request.ASN,
		Method:       request.Method,
		Host:         strings.ToLower(strings.TrimRight(strings.TrimSpace(request.Host), ".")),
		Path:         path,
		Status:       request.Status,
		Score:        request.Score,
		Outcome:      request.Outcome,
		Rules:        request.Rules,
		UA:           redact.UserAgent(request.UA),
		BytesOut:     request.BytesOut,
		Summary:      fmt.Sprintf("%s %s %d %s", request.Method, path, request.Status, request.Outcome),
	}
}

// applyIPModeToText is applyIPMode for the event log, which stores addresses as text.
func applyIPModeToText(address, ipMode string) string {
	if address == "" || ipMode == config.IPNone {
		return ""
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		if ipMode == config.IPFull {
			return address
		}
		return ""
	}
	return applyIPMode(parsed, ipMode)
}

// applyIPMode returns the address as ip_mode wants it:
//
//   - truncated (default): the network, /24 for IPv4 and /48 for IPv6
//   - full: the address
//   - none: ""
func applyIPMode(address netip.Addr, ipMode string) string {
	if !address.IsValid() || ipMode == config.IPNone {
		return ""
	}
	address = address.Unmap()
	if ipMode == config.IPFull {
		return address.String()
	}
	bits := 24
	if address.Is6() {
		bits = 48
	}
	network, err := address.Prefix(bits)
	if err != nil {
		return ""
	}
	return network.Masked().String()
}
