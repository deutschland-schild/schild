package sink

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/deutschland-schild/schild/gateway/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/feature/export/internal/export_record"
	"github.com/deutschland-schild/schild/gateway/internal/lib/ratelog"
)

// NATSSink publishes each record as a JSON message:
//
//   - events to <subject_prefix>.events.<type> (e.g. schild.events.request.blocked)
//   - requests to <subject_prefix>.requests
//
// With jetstream on, the server confirms every message, otherwise only the batch.
// A server that is down does not keep the gateway from starting: Send tries to
// connect again.
type NATSSink struct {
	// dependencies
	cfg         config.NATSConfig
	gatewayName string
	log         *slog.Logger

	// instantiated
	connectOptions []nats.Option
	serverURLs     string

	// state
	connectionLock sync.Mutex // for connection and jetStream
	connection     *nats.Conn
	jetStream      jetstream.JetStream
}

// NewNATSSink reads the credentials from their files. It does not connect.
func NewNATSSink(cfg config.NATSConfig, gatewayName string, log *slog.Logger) (*NATSSink, error) {
	if log == nil {
		log = slog.Default()
	}
	connectOptions := []nats.Option{
		nats.Timeout(time.Duration(cmp.Or(cfg.Timeout, config.DefaultTimeout))),
		nats.MaxReconnects(-1),
		// While the connection is down a message fails and counts as dropped. With the buffer
		// of nats.go it would arrive later and count as dropped all the same.
		nats.ReconnectBufSize(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				ratelog.Warn(log, "nats export disconnected", "err", err)
			}
		}),
		nats.ReconnectHandler(func(connection *nats.Conn) {
			log.Info("nats export reconnected", "url", connection.ConnectedUrl())
		}),
	}
	if cfg.CredsFile != "" {
		if _, err := readSecretFile(cfg.CredsFile); err != nil {
			return nil, fmt.Errorf("creds_file: %w", err)
		}
		connectOptions = append(connectOptions, nats.UserCredentials(cfg.CredsFile))
	}
	if cfg.NKeyFile != "" {
		opt, err := nats.NkeyOptionFromSeed(cfg.NKeyFile)
		if err != nil {
			return nil, fmt.Errorf("nkey_file: %w", err)
		}
		connectOptions = append(connectOptions, opt)
	}
	if cfg.TokenFile != "" {
		token, err := readSecretFile(cfg.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("token_file: %w", err)
		}
		connectOptions = append(connectOptions, nats.Token(token))
	}
	if cfg.CAFile != "" {
		connectOptions = append(connectOptions, nats.RootCAs(cfg.CAFile))
	}

	return &NATSSink{
		cfg:            cfg,
		gatewayName:    gatewayName,
		log:            log,
		connectOptions: connectOptions,
		serverURLs:     strings.Join(cfg.URLs, ","),
	}, nil
}

// Connect connects at the start, so that a wrong address is in the log before the
// first event.
func (s *NATSSink) Connect(ctx context.Context) {
	if err := s.ensureConnected(ctx); err != nil {
		ratelog.Warn(s.log, "nats export initial connect failed (will retry on send)", "err", err)
	}
}

func (s *NATSSink) NameGateway(gatewayName string) { s.gatewayName = gatewayName }

func (s *NATSSink) Name() string { return "nats" }

func (s *NATSSink) ensureConnected(ctx context.Context) error {
	s.connectionLock.Lock()
	defer s.connectionLock.Unlock()
	if s.connection != nil && !s.connection.IsClosed() {
		return nil
	}
	connection, err := connectUntil(ctx, s.serverURLs, append(slices.Clone(s.connectOptions), nats.Name("schild-"+s.gatewayName))...)
	if err != nil {
		return err
	}
	s.connection = connection
	if s.cfg.JetStream {
		jetStream, err := jetstream.New(connection)
		if err != nil {
			connection.Close()
			s.connection = nil
			return err
		}
		s.jetStream = jetStream
	}
	return nil
}

// connectUntil is nats.Connect that gives up when ctx ends: nats.go takes no context there.
func connectUntil(ctx context.Context, serverURLs string, options ...nats.Option) (*nats.Conn, error) {
	type result struct {
		connection *nats.Conn
		err        error
	}
	connected := make(chan result, 1)
	go func() {
		connection, err := nats.Connect(serverURLs, options...)
		connected <- result{connection, err}
	}()
	select {
	case r := <-connected:
		return r.connection, r.err
	case <-ctx.Done():
		go func() { // nats.Timeout ends it
			if r := <-connected; r.connection != nil {
				r.connection.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (s *NATSSink) subject(record export_record.ExportRecord) string {
	prefix := s.cfg.SubjectPrefix
	if prefix == "" {
		prefix = config.DefaultSubjectPrefix
	}
	if record.Stream == export_record.StreamRequest {
		return prefix + ".requests"
	}
	return prefix + ".events." + shortEventType(record.Type)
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

func (s *NATSSink) Send(ctx context.Context, batch []export_record.ExportRecord) (sent int, err error) {
	if err := s.ensureConnected(ctx); err != nil {
		return 0, err
	}
	s.connectionLock.Lock()
	connection := s.connection
	jetStream := s.jetStream
	s.connectionLock.Unlock()

	if connection == nil || connection.IsClosed() {
		return 0, fmt.Errorf("nats connection is closed")
	}

	if s.cfg.JetStream && jetStream != nil {
		for i, record := range batch {
			payload, err := json.Marshal(record)
			if err != nil {
				return i, err
			}
			publishContext, cancel := context.WithTimeout(ctx, time.Duration(cmp.Or(s.cfg.Timeout, config.DefaultTimeout)))
			_, err = jetStream.Publish(publishContext, s.subject(record), payload)
			cancel()
			if err != nil {
				return i, err
			}
		}
		return len(batch), nil
	}

	for _, record := range batch {
		payload, err := json.Marshal(record)
		if err != nil {
			return 0, err
		}
		if err := connection.Publish(s.subject(record), payload); err != nil {
			return 0, err
		}
	}
	flushContext, cancel := context.WithTimeout(ctx, time.Duration(cmp.Or(s.cfg.Timeout, config.DefaultTimeout)))
	defer cancel()
	if err := connection.FlushWithContext(flushContext); err != nil {
		return 0, err
	}
	return len(batch), nil
}

func (s *NATSSink) Close() error {
	s.connectionLock.Lock()
	connection := s.connection
	s.connection = nil
	s.jetStream = nil
	s.connectionLock.Unlock()
	if connection != nil && !connection.IsClosed() {
		_ = connection.Drain()
		connection.Close()
	}
	return nil
}

var (
	_ ExportSink   = (*NATSSink)(nil)
	_ NamesGateway = (*NATSSink)(nil)
)
