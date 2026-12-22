package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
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
	cfg  config.NATSExport
	node string
	log  *slog.Logger

	// instantiated
	opts    []nats.Option
	urlList string

	// state
	mu sync.Mutex // for nc and js
	nc *nats.Conn
	js jetstream.JetStream
}

// NewNATSSink reads the credentials from their files. It does not connect.
func NewNATSSink(cfg config.NATSExport, node string, log *slog.Logger) (*NATSSink, error) {
	if log == nil {
		log = slog.Default()
	}
	opts := []nats.Option{
		nats.Name("schild-" + node),
		nats.Timeout(cfg.Timeout()),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				ratelog.Warn(log, "nats export disconnected", "err", err)
			}
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			log.Info("nats export reconnected", "url", nc.ConnectedUrl())
		}),
	}
	if cfg.CredsFile != "" {
		if _, err := readSecretFile(cfg.CredsFile); err != nil {
			return nil, fmt.Errorf("creds_file: %w", err)
		}
		opts = append(opts, nats.UserCredentials(cfg.CredsFile))
	}
	if cfg.NKeyFile != "" {
		opt, err := nats.NkeyOptionFromSeed(cfg.NKeyFile)
		if err != nil {
			return nil, fmt.Errorf("nkey_file: %w", err)
		}
		opts = append(opts, opt)
	}
	if cfg.TokenFile != "" {
		tok, err := readSecretFile(cfg.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("token_file: %w", err)
		}
		opts = append(opts, nats.Token(tok))
	}
	if cfg.CAFile != "" {
		opts = append(opts, nats.RootCAs(cfg.CAFile))
	}

	return &NATSSink{
		cfg:     cfg,
		node:    node,
		log:     log,
		opts:    opts,
		urlList: strings.Join(cfg.URLs, ","),
	}, nil
}

// Connect connects at the start, so that a wrong address is in the log before the
// first event.
func (s *NATSSink) Connect() {
	if err := s.ensureConnected(); err != nil {
		ratelog.Warn(s.log, "nats export initial connect failed (will retry on send)", "err", err)
	}
}

func (s *NATSSink) Name() string { return "nats" }

func (s *NATSSink) ensureConnected() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nc != nil && !s.nc.IsClosed() {
		return nil
	}
	nc, err := nats.Connect(s.urlList, s.opts...)
	if err != nil {
		return err
	}
	s.nc = nc
	if s.cfg.JetStream {
		js, err := jetstream.New(nc)
		if err != nil {
			nc.Close()
			s.nc = nil
			return err
		}
		s.js = js
	}
	return nil
}

func (s *NATSSink) subject(rec ExportRecord) string {
	prefix := s.cfg.SubjectPrefix
	if prefix == "" {
		prefix = config.DefaultNATSSubjectPrefix
	}
	if rec.Stream == StreamRequest {
		return prefix + ".requests"
	}
	return prefix + ".events." + shortEventType(rec.Type)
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

func (s *NATSSink) Send(ctx context.Context, batch []ExportRecord) (sent int, err error) {
	if err := s.ensureConnected(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	nc := s.nc
	js := s.js
	s.mu.Unlock()

	if nc == nil || nc.IsClosed() {
		return 0, fmt.Errorf("nats connection is closed")
	}

	if s.cfg.JetStream && js != nil {
		for i, rec := range batch {
			payload, err := json.Marshal(rec)
			if err != nil {
				return i, err
			}
			pctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout())
			_, err = js.Publish(pctx, s.subject(rec), payload)
			cancel()
			if err != nil {
				return i, err
			}
		}
		return len(batch), nil
	}

	for _, rec := range batch {
		payload, err := json.Marshal(rec)
		if err != nil {
			return 0, err
		}
		if err := nc.Publish(s.subject(rec), payload); err != nil {
			return 0, err
		}
	}
	if err := nc.FlushTimeout(s.cfg.Timeout()); err != nil {
		return 0, err
	}
	return len(batch), nil
}

func (s *NATSSink) Close() error {
	s.mu.Lock()
	nc := s.nc
	s.nc = nil
	s.js = nil
	s.mu.Unlock()
	if nc != nil && !nc.IsClosed() {
		_ = nc.Drain()
		nc.Close()
	}
	return nil
}

var _ ExportSink = (*NATSSink)(nil)
