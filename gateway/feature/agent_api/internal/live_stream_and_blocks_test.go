//go:build !release

package internal_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/netclass"
	agent_api "github.com/deutschland-schild/schild/gateway/feature/agent_api/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

type sseFrame struct {
	id    string
	event string
	data  string
}

func readSSEEvents(t *testing.T, ctx context.Context, srv *httptest.Server, path, tok, lastEventID string) (<-chan sseFrame, <-chan struct{}) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = listen
	req.Header.Set("Authorization", "Bearer "+tok)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: status %d", path, resp.StatusCode)
	}
	frames := make(chan sseFrame, 32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(resp.Body)
		var cur sseFrame
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if cur.data != "" {
					frames <- cur
				}
				cur = sseFrame{}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if v, ok := strings.CutPrefix(line, "id: "); ok {
				cur.id = v
			} else if v, ok := strings.CutPrefix(line, "event: "); ok {
				cur.event = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				cur.data = v
			}
		}
	}()
	return frames, done
}

func TestEventStreamLiveFiltersAndReplay(t *testing.T) {
	a := blockAgent(t, "autoblock")
	tok := a.token(contractapi.ScopeAgentRead, "watcher")

	// Invalid query parameters and Last-Event-ID must be rejected cleanly.
	for _, path := range []string{
		"/agent/v0/events/stream?min_score=-1",
		"/agent/v0/events/stream?min_score=99999",
		"/agent/v0/events/stream?net_class=not_a_class",
	} {
		w := a.do("GET", path, tok, "", "")
		if w.Code != 400 {
			t.Fatalf("%s: want 400, got %d %s", path, w.Code, w.Body)
		}
	}

	srv := httptest.NewServer(a.srv)
	defer srv.Close()

	// Malformed Last-Event-ID -> 400.
	req, _ := http.NewRequest("GET", srv.URL+"/agent/v0/events/stream", nil)
	req.Host = listen
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Last-Event-ID", "not-a-uuid")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("bad Last-Event-ID: want 400, got %d", resp.StatusCode)
	}

	// Open filtered live stream: only blocked events with min_score=5 and net_class=hosting.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	frames, _ := readSSEEvents(t, ctx, srv, "/agent/v0/events/stream?outcome=blocked&min_score=5&net_class=hosting", tok, "")

	// Benign traffic should not match the filtered stream.
	a.h.Visit("GET", "/hello", attacker, "", "")
	// Malicious traffic should trigger a blocked WAF event with score >= 5.
	a.h.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", attacker, "", "")

	var first contractapi.Event
	select {
	case f := <-frames:
		if f.event != "event" || f.id == "" {
			t.Fatalf("unexpected frame: %+v", f)
		}
		validate(t, "gateway-agent.openapi.yaml", "AgentEvent", []byte(f.data))
		if err := json.Unmarshal([]byte(f.data), &first); err != nil {
			t.Fatal(err)
		}
		if first.ID != f.id || first.Outcome != "blocked" || first.Score < 5 || first.Geo == nil || first.Geo.NetClass != netclass.Hosting {
			t.Fatalf("unexpected event: %+v", first)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for live SSE event")
	}

	// Close first stream, emit a second blocked event, then reconnect with Last-Event-ID.
	cancel()
	a.h.Flush()

	secondIP := "203.0.113.58" // hosting in geo fixture
	a.h.Visit("GET", "/?q=%3Cscript%3Ealert(2)%3C%2Fscript%3E", secondIP, "", "")
	a.h.Flush()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	replayFrames, _ := readSSEEvents(t, ctx2, srv, "/agent/v0/events/stream?outcome=blocked&min_score=5", tok, first.ID)
	select {
	case f := <-replayFrames:
		var ev contractapi.Event
		if err := json.Unmarshal([]byte(f.data), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.ID == first.ID {
			t.Fatalf("replayed duplicate Last-Event-ID %s", first.ID)
		}
		if ev.Outcome != "blocked" || ev.Score < 5 {
			t.Fatalf("unexpected replayed event: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replayed SSE event")
	}
}

func TestEventStreamEndsWithTokenRevocation(t *testing.T) {
	a := newAgent(t, "")
	agent_api.SetStreamCheck(serverOf(a.h), 50*time.Millisecond)
	srv := httptest.NewServer(a.srv)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, done := readSSEEvents(t, ctx, srv, "/agent/v0/events/stream", a.token, "")

	select {
	case <-done:
		t.Fatal("event stream ended before revocation")
	case <-time.After(250 * time.Millisecond):
	}
	if err := apptest.DatabaseOf(a.h.Gateway).RevokeAgentToken(context.Background(), contractapi.TokenID(a.token), time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("event stream still open after token revocation")
	}
}

func TestListAgentEventsMinScoreAndNetClass(t *testing.T) {
	a := blockAgent(t, "autoblock")
	tok := a.token(contractapi.ScopeAgentRead, "reader")

	a.h.Visit("GET", "/ok", attacker, "", "")
	a.h.Visit("GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", attacker, "", "")
	a.h.Flush()

	from := url.QueryEscape(time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
	to := url.QueryEscape(time.Now().UTC().Add(time.Hour).Format(time.RFC3339))

	w := a.do("GET", fmt.Sprintf("/agent/v0/events?from=%s&to=%s&min_score=5&net_class=hosting", from, to), tok, "", "")
	if w.Code != 200 {
		t.Fatalf("listEvents: %d %s", w.Code, w.Body)
	}
	validate(t, "gateway-agent.openapi.yaml", "AgentEventPage", w.Body.Bytes())
	var page contractapi.EventPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) == 0 {
		t.Fatalf("expected matching high-score hosting event, got 0")
	}
	for _, ev := range page.Items {
		if ev.Score < 5 || ev.Geo == nil || ev.Geo.NetClass != netclass.Hosting {
			t.Fatalf("event did not match filter: %+v", ev)
		}
	}

	// Non-matching net_class returns empty list.
	w = a.do("GET", fmt.Sprintf("/agent/v0/events?from=%s&to=%s&min_score=5&net_class=residential", from, to), tok, "", "")
	if w.Code != 200 {
		t.Fatalf("listEvents residential: %d %s", w.Code, w.Body)
	}
	var empty contractapi.EventPage
	if err := json.Unmarshal(w.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if len(empty.Items) != 0 {
		t.Fatalf("expected 0 residential events, got %d", len(empty.Items))
	}
}

func TestListAgentBlocksAndBudgetHeaders(t *testing.T) {
	a := blockAgent(t, "autoblock")
	readTok := a.token(contractapi.ScopeAgentRead, "observer")
	writeTok := a.token(contractapi.ScopeBlocksWrite, "sentinel")

	// Initially no running blocks.
	w := a.do("GET", blocksPath, writeTok, "", "")
	if w.Code != 200 {
		t.Fatalf("GET /blocks: %d %s", w.Code, w.Body)
	}
	validate(t, "gateway-agent.openapi.yaml", "AgentBlockList", w.Body.Bytes())
	var list contractapi.BlockList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 0 || len(list.Items) != 0 || list.Budget.WritesUsed != 0 || list.Budget.WritesRemaining != list.Budget.WritesPerHour {
		t.Fatalf("initial block list: %+v", list)
	}

	// Create a block and verify budget headers on POST /blocks.
	_, ev := incidentOf(t, a, attacker)
	w = a.do("POST", blocksPath, writeTok, "application/json", blockBody("event_id", ev, 3600))
	if w.Code != 200 {
		t.Fatalf("POST /blocks: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("X-Block-Budget-Limit") == "" || w.Header().Get("X-Block-Budget-Remaining") == "" || w.Header().Get("X-Block-Cap-Running") != "1" {
		t.Fatalf("missing/wrong budget headers: %+v", w.Header())
	}

	// GET /blocks with agent:read sees the active block without leaking the raw IP.
	w = a.do("GET", blocksPath+"?source=agent&net_class=hosting", readTok, "", "")
	if w.Code != 200 {
		t.Fatalf("GET /blocks filtered: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), attacker) {
		t.Fatalf("raw IP leaked in GET /blocks: %s", w.Body)
	}
	validate(t, "gateway-agent.openapi.yaml", "AgentBlockList", w.Body.Bytes())
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || len(list.Items) != 1 || !list.Items[0].Source.IsAgent() || list.Items[0].NetClass != netclass.Hosting || list.Budget.Running != 1 {
		t.Fatalf("unexpected block list: %+v", list)
	}

	// Non-matching source filter returns 0 items.
	w = a.do("GET", blocksPath+"?source=behaviour", readTok, "", "")
	if w.Code != 200 {
		t.Fatalf("GET /blocks source=behaviour: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 0 || len(list.Items) != 0 {
		t.Fatalf("expected 0 behaviour blocks, got %+v", list)
	}

	// Invalid filters -> 400.
	for _, path := range []string{blocksPath + "?source=INVALID!", blocksPath + "?net_class=bogus"} {
		w = a.do("GET", path, readTok, "", "")
		if w.Code != 400 {
			t.Fatalf("%s: want 400, got %d", path, w.Code)
		}
	}
}

type failingFlushWriter struct {
	hdr        http.Header
	code       int
	deadlines  []time.Time
	flushCalls int
	failAfter  int
}

func (f *failingFlushWriter) Header() http.Header {
	if f.hdr == nil {
		f.hdr = make(http.Header)
	}
	return f.hdr
}
func (f *failingFlushWriter) WriteHeader(statusCode int)  { f.code = statusCode }
func (f *failingFlushWriter) Write(p []byte) (int, error) { return len(p), nil }
func (f *failingFlushWriter) SetWriteDeadline(t time.Time) error {
	f.deadlines = append(f.deadlines, t)
	return nil
}
func (f *failingFlushWriter) FlushError() error {
	f.flushCalls++
	if f.flushCalls > f.failAfter {
		return context.DeadlineExceeded
	}
	return nil
}

func TestEventStreamWriteDeadlineAndFlushError(t *testing.T) {
	a := newAgent(t, "")
	agent_api.SetStreamCheck(serverOf(a.h), 25*time.Millisecond)

	fw := &failingFlushWriter{failAfter: 1}
	req, err := http.NewRequest("GET", "http://"+listen+"/agent/v0/events/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = listen
	req.Header.Set("Authorization", "Bearer "+a.token)

	done := make(chan struct{})
	go func() {
		defer close(done)
		a.srv.ServeHTTP(fw, req)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("event stream did not exit after keep-alive flush timeout")
	}
	if fw.code != http.StatusOK {
		t.Fatalf("status: want 200, got %d", fw.code)
	}
	if len(fw.deadlines) < 2 || fw.deadlines[0].IsZero() || !fw.deadlines[1].IsZero() {
		t.Fatalf("expected non-zero write deadline before flush and zero after, got %v", fw.deadlines)
	}
	// Subscriber slot must have been released cleanly: another stream opens with 200.
	fw2 := &failingFlushWriter{failAfter: 0}
	a.srv.ServeHTTP(fw2, req)
	if fw2.code != http.StatusOK {
		t.Fatalf("subsequent stream status: want 200, got %d", fw2.code)
	}
}
