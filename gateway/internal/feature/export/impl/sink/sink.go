// Package sink holds the targets of the export. Each of them is an ExportSink:
//
//   - NATSSink: NATS, plain or JetStream
//   - OTLPSink: OTLP over HTTP (OpenTelemetry)
//
// A sink sends one batch at a time. Queues, batches and the counting of what is
// lost are the work of the ExportService.
package sink

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// ExportSink is one target, such as an OTLP endpoint or a NATS server.
type ExportSink interface {
	Name() string
	// Connect opens a connection that Send would open otherwise. It logs a
	// failure, and Send tries again.
	Connect()
	// Send delivers the records in their order. After an error, sent is how
	// many from the front of batch have arrived for sure.
	Send(ctx context.Context, batch []ExportRecord) (sent int, err error)
	Close() error
}

// ExportRecord is one event or one request. NATS gets it as this JSON, OTLP as
// attributes of a log record.
type ExportRecord struct {
	Time         string   `json:"time"`
	TimeUnixNano int64    `json:"-"`
	Node         string   `json:"node"`
	Stream       string   `json:"stream"`
	Site         string   `json:"site,omitempty"`
	Type         string   `json:"type"`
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

// The values of ExportRecord.Stream.
const (
	StreamEvent   = "event"
	StreamRequest = "request"
)

// readSecretFile reads a single secret value from path and trims surrounding
// whitespace/newlines. Fails if the file cannot be read or is empty.
func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("secret file %s is empty", path)
	}
	return s, nil
}
