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

	"github.com/deutschland-schild/schild/gateway/internal/feature/export/impl/export_record"
)

// ExportSink is one target, such as an OTLP endpoint or a NATS server.
type ExportSink interface {
	Name() string
	// Connect opens a connection that Send would open otherwise. It logs a
	// failure, and Send tries again. It gives up when ctx ends.
	Connect(ctx context.Context)
	// Send delivers the records in their order. After an error, sent is how
	// many from the front of batch have arrived for sure.
	Send(ctx context.Context, batch []export_record.ExportRecord) (sent int, err error)
	Close() error
}

// NamesGateway is a sink that tells its target which gateway sends.
type NamesGateway interface {
	// NameGateway is called before Connect and the first Send.
	NameGateway(gatewayNodeID string)
}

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
