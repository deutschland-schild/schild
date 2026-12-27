package internal

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/feature/export/config"
	"github.com/deutschland-schild/schild/gateway/feature/export/internal/export_record"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
)

type publishedMsg struct {
	Subject string
	Payload []byte
}

// mockNATSServer speaks enough of the NATS wire protocol (INFO, CONNECT, PING,
// PUB, SUB, HPUB) to test the real nats.go client for Core NATS and JetStream.
type mockNATSServer struct {
	ln           net.Listener
	requireToken string
	acks         uint64 // JetStream confirms that many messages, 0: all
	mu           sync.Mutex
	msgs         []publishedMsg
	jsSeq        uint64
}

func startMockNATS(t *testing.T, requireToken string) *mockNATSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockNATSServer{ln: ln, requireToken: requireToken}
	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockNATSServer) URL() string {
	return "nats://" + s.ln.Addr().String()
}

func (s *mockNATSServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *mockNATSServer) handleConn(c net.Conn) {
	defer c.Close()
	addr := s.ln.Addr().(*net.TCPAddr)
	info := fmt.Sprintf(`INFO {"server_id":"MOCK","server_name":"mock","version":"2.10.0","proto":1,"host":"127.0.0.1","port":%d,"headers":true,"max_payload":1048576,"jetstream":true}`+"\r\n", addr.Port)
	_, _ = c.Write([]byte(info))

	br := bufio.NewReader(c)
	subs := map[string]string{} // subject prefix -> sid
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "CONNECT "):
			if s.requireToken != "" && !strings.Contains(line, s.requireToken) {
				_, _ = c.Write([]byte("-ERR 'Authorization Violation'\r\n"))
				return
			}
		case line == "PING":
			_, _ = c.Write([]byte("PONG\r\n"))
		case strings.HasPrefix(line, "SUB "):
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				subs[parts[1]] = parts[len(parts)-1]
			}
		case strings.HasPrefix(line, "PUB "):
			parts := strings.Fields(line)
			if len(parts) < 3 {
				return
			}
			subj := parts[1]
			reply := ""
			sizeIdx := 2
			if len(parts) == 4 {
				reply = parts[2]
				sizeIdx = 3
			}
			n, err := strconv.Atoi(parts[sizeIdx])
			if err != nil {
				return
			}
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			payload := append([]byte(nil), buf[:n]...)
			s.mu.Lock()
			s.msgs = append(s.msgs, publishedMsg{Subject: subj, Payload: payload})
			s.jsSeq++
			seq := s.jsSeq
			s.mu.Unlock()
			if reply != "" && (s.acks == 0 || seq <= s.acks) {
				// Reply with a JetStream PubAck if a reply inbox was provided.
				ack := fmt.Sprintf(`{"stream":"SCHILD","seq":%d}`, seq)
				sid := "1"
				for pat, id := range subs {
					if pat == reply || (strings.HasSuffix(pat, ".*") && strings.HasPrefix(reply, strings.TrimSuffix(pat, "*"))) {
						sid = id
						break
					}
				}
				_, _ = c.Write([]byte(fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", reply, sid, len(ack), ack)))
			}
		case strings.HasPrefix(line, "HPUB "):
			parts := strings.Fields(line)
			if len(parts) < 4 {
				return
			}
			subj := parts[1]
			reply := ""
			hdrIdx, totIdx := 2, 3
			if len(parts) == 5 {
				reply = parts[2]
				hdrIdx, totIdx = 3, 4
			}
			hdrLen, _ := strconv.Atoi(parts[hdrIdx])
			totLen, _ := strconv.Atoi(parts[totIdx])
			buf := make([]byte, totLen+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			payload := append([]byte(nil), buf[hdrLen:totLen]...)
			s.mu.Lock()
			s.msgs = append(s.msgs, publishedMsg{Subject: subj, Payload: payload})
			s.jsSeq++
			seq := s.jsSeq
			s.mu.Unlock()
			if reply != "" && (s.acks == 0 || seq <= s.acks) {
				ack := fmt.Sprintf(`{"stream":"SCHILD","seq":%d}`, seq)
				sid := "1"
				for pat, id := range subs {
					if pat == reply || (strings.HasSuffix(pat, ".*") && strings.HasPrefix(reply, strings.TrimSuffix(pat, "*"))) {
						sid = id
						break
					}
				}
				_, _ = c.Write([]byte(fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", reply, sid, len(ack), ack)))
			}
		}
	}
}

func (s *mockNATSServer) Messages() []publishedMsg {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]publishedMsg, len(s.msgs))
	copy(out, s.msgs)
	return out
}

func TestNATSSinkCoreAndJetStream(t *testing.T) {
	for _, jetstream := range []bool{false, true} {
		name := "core"
		if jetstream {
			name = "jetstream"
		}
		t.Run(name, func(t *testing.T) {
			srv := startMockNATS(t, "test-nats-token")
			tokFile := filepath.Join(t.TempDir(), "nats.token")
			if err := os.WriteFile(tokFile, []byte("test-nats-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			on := true
			cfg := config.ExportConfig{
				Streams:       config.StreamsConfig{Events: &on, Requests: true},
				IPMode:        config.IPFull,
				QueueSize:     64,
				BatchSize:     10,
				FlushInterval: caddy.Duration(100 * time.Millisecond),
				NATS: config.NATSConfig{
					Enabled:       true,
					URLs:          []string{srv.URL()},
					SubjectPrefix: "schild.prod",
					JetStream:     jetstream,
					TokenFile:     tokFile,
					Timeout:       caddy.Duration(2 * time.Second),
				},
			}
			d, err := NewExportService(cfg, "gw-2", nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			m := connectToMetrics(t, d)
			d.Start()

			d.OnEventsStored([]*stored_events.EventRow{{
				ID:      "ev-99",
				Time:    time.Date(2026, 12, 17, 12, 30, 0, 0, time.UTC),
				Type:    "schild.request.blocked.v1",
				IP:      "203.0.113.9",
				Site:    "neos.example",
				Outcome: "blocked",
			}})
			d.OnRequestServed(monitoring.ServedRequest{
				Time:    time.Date(2026, 12, 17, 12, 30, 1, 0, time.UTC),
				Client:  netip.MustParseAddr("198.51.100.12"),
				Site:    "neos.example",
				RawPath: "/neos/login",
				Status:  200,
			})

			sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer scancel()
			d.drainQueuesAndClose(sctx)

			msgs := srv.Messages()
			if len(msgs) != 2 {
				t.Fatalf("got %d NATS messages, want 2", len(msgs))
			}
			if msgs[0].Subject != "schild.prod.events.request.blocked" {
				t.Fatalf("event subject = %q, want schild.prod.events.request.blocked", msgs[0].Subject)
			}
			if msgs[1].Subject != "schild.prod.requests" {
				t.Fatalf("request subject = %q, want schild.prod.requests", msgs[1].Subject)
			}
			var rec export_record.ExportRecord
			if err := json.Unmarshal(msgs[0].Payload, &rec); err != nil {
				t.Fatalf("unmarshal event: %v", err)
			}
			if rec.Node != "gw-2" || rec.IP != "203.0.113.9" || rec.Site != "neos.example" {
				t.Fatalf("event record = %+v", rec)
			}
			if sent := testutil.ToFloat64(m.ExportSent.WithLabelValues("nats")); sent != 2 {
				t.Fatalf("schild_export_sent_total = %v, want 2", sent)
			}
		})
	}
}

// TestNATSConnectsAtStart: a config may still be refused after New, so New opens
// no connection.
func TestNATSConnectsAtStart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	d, err := NewExportService(config.ExportConfig{NATS: config.NATSConfig{Enabled: true, URLs: []string{"nats://" + ln.Addr().String()}, Timeout: caddy.Duration(500 * time.Millisecond)}}, "gw-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
		t.Error("New connects")
	case <-time.After(100 * time.Millisecond):
	}
	d.Start()
	defer d.Stop()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Error("Start does not connect")
	}
}

// TestJetStreamCountsWhatArrived: when the target stops in the middle of a batch,
// the records before that are sent, and only the rest is dropped.
func TestJetStreamCountsWhatArrived(t *testing.T) {
	srv := startMockNATS(t, "")
	srv.acks = 2
	e, err := NewExportService(config.ExportConfig{BatchSize: 5, FlushInterval: caddy.Duration(60 * time.Second), NATS: config.NATSConfig{
		Enabled: true, URLs: []string{srv.URL()}, JetStream: true, Timeout: caddy.Duration(200 * time.Millisecond),
	}}, "gw-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := connectToMetrics(t, e)
	for range 5 {
		e.OnEventsStored([]*stored_events.EventRow{{ID: "ev", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	}
	e.Start()
	e.Stop()
	sent, dropped := testutil.ToFloat64(m.ExportSent.WithLabelValues("nats")), testutil.ToFloat64(m.ExportDropped.WithLabelValues("nats"))
	if sent != 2 || dropped != 3 {
		t.Errorf("%v records sent and %v dropped, want 2 and 3", sent, dropped)
	}
}

// TestStopInterruptsASilentServer: a server that takes the connection and says nothing holds up
// Stop no longer than a sink may take, and what is lost is counted by then.
func TestStopInterruptsASilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	e, err := NewExportService(config.ExportConfig{NATS: config.NATSConfig{Enabled: true, URLs: []string{"nats://" + ln.Addr().String()}, Timeout: caddy.Duration(30 * time.Second)}}, "gw-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := connectToMetrics(t, e)
	e.Start()
	e.OnEventsStored([]*stored_events.EventRow{{ID: "ev", Time: time.Now(), Type: "schild.request.blocked.v1"}})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	e.drainQueuesAndClose(ctx)
	if took := time.Since(begin); took > 900*time.Millisecond {
		t.Errorf("took %v", took)
	}
	if n := testutil.ToFloat64(m.ExportDropped.WithLabelValues("nats")); n != 1 {
		t.Errorf("%v records counted as dropped, want 1", n)
	}
}
