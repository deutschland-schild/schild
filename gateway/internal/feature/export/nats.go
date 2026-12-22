package export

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

// natsSink publishes JSON records to NATS (Core NATS or JetStream).
// Connection failures at startup never block the gateway from starting; the
// worker connects lazily on Send and relies on nats.go's auto-reconnect.
type natsSink struct {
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

// newNATSSink validates file-based credentials and builds the NATS sink.
func newNATSSink(cfg config.NATSExport, node string, log *slog.Logger) (*natsSink, error) {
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

	return &natsSink{
		cfg:     cfg,
		node:    node,
		log:     log,
		opts:    opts,
		urlList: strings.Join(cfg.URLs, ","),
	}, nil
}

// Connect connects at the start, so that a wrong address is in the log before the
// first event.
func (s *natsSink) Connect() {
	if err := s.ensureConnected(); err != nil {
		ratelog.Warn(s.log, "nats export initial connect failed (will retry on send)", "err", err)
	}
}

// Name names the target in the log and the metrics.
func (s *natsSink) Name() string { return "nats" }

func (s *natsSink) ensureConnected() error {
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

func (s *natsSink) subject(rec record) string {
	prefix := s.cfg.SubjectPrefix
	if prefix == "" {
		prefix = config.DefaultNATSSubjectPrefix
	}
	if rec.Stream == streamRequest {
		return prefix + ".requests"
	}
	short := rec.ShortType
	if short == "" {
		short = shortEventType(rec.Type)
	}
	return prefix + ".events." + short
}

// Send publishes every record in batch as JSON to NATS. JetStream confirms each
// one, Core NATS only the whole batch.
func (s *natsSink) Send(ctx context.Context, batch []record) (sent int, err error) {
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

// Close drains and closes the NATS connection.
func (s *natsSink) Close() error {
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
