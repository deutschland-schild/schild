package exporter

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
)

// VictoriaLogsSink pushes gzip-compressed NDJSON batches to VictoriaLogs'
// /insert/jsonline endpoint using Go's standard library only.
type VictoriaLogsSink struct {
	endpoint    string
	bearerToken string
	basicUser   string
	basicPass   string
	extraFields map[string]string
	client      *http.Client
}

// NewVictoriaLogsSink validates credentials and builds the VictoriaLogs sink.
func NewVictoriaLogsSink(cfg config.VictoriaLogsExport) (*VictoriaLogsSink, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if q.Get("_time_field") == "" {
		q.Set("_time_field", "time")
	}
	if q.Get("_msg_field") == "" {
		q.Set("_msg_field", "summary")
	}
	if q.Get("_stream_fields") == "" && len(cfg.StreamFields) > 0 {
		q.Set("_stream_fields", strings.Join(cfg.StreamFields, ","))
	}
	u.RawQuery = q.Encode()

	s := &VictoriaLogsSink{
		endpoint: u.String(),
		client:   &http.Client{Timeout: cfg.Timeout()},
	}
	if len(cfg.ExtraFields) > 0 {
		s.extraFields = make(map[string]string, len(cfg.ExtraFields))
		for k, v := range cfg.ExtraFields {
			s.extraFields[k] = v
		}
	}
	if cfg.BearerTokenFile != "" {
		tok, err := ReadSecretFile(cfg.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("bearer_token_file: %w", err)
		}
		s.bearerToken = tok
	}
	if cfg.BasicAuth.Username != "" {
		pass, err := ReadSecretFile(cfg.BasicAuth.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("basic_auth.password_file: %w", err)
		}
		s.basicUser = cfg.BasicAuth.Username
		s.basicPass = pass
	}
	return s, nil
}

// Name implements Sink.
func (s *VictoriaLogsSink) Name() string { return "victorialogs" }

// Send encodes batch as gzip-compressed NDJSON and POSTs it to VictoriaLogs.
func (s *VictoriaLogsSink) Send(ctx context.Context, batch []Record) error {
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	for _, rec := range batch {
		line, err := s.encodeLine(rec)
		if err != nil {
			_ = gz.Close()
			return err
		}
		if _, err := gz.Write(line); err != nil {
			_ = gz.Close()
			return err
		}
		if _, err := gz.Write([]byte{'\n'}); err != nil {
			_ = gz.Close()
			return err
		}
	}
	if err := gz.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/stream+json")
	req.Header.Set("Content-Encoding", "gzip")
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	} else if s.basicUser != "" {
		req.SetBasicAuth(s.basicUser, s.basicPass)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("victorialogs HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

func (s *VictoriaLogsSink) encodeLine(rec Record) ([]byte, error) {
	b, err := json.Marshal(rec)
	if err != nil || len(s.extraFields) == 0 {
		return b, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for k, v := range s.extraFields {
		if _, exists := m[k]; !exists {
			m[k] = v
		}
	}
	return json.Marshal(m)
}

// Close implements Sink.
func (s *VictoriaLogsSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
