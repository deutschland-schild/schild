package for_cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// storedReports are the reports of one gateway in memory.
type storedReports struct {
	mu     sync.Mutex
	digest string // of the own report, "" for none
	report []byte
	peers  map[string][]byte
}

func (s *storedReports) LocalReportRaw(context.Context) (servercheck.HostReportInfo, []byte, bool, error) {
	return servercheck.HostReportInfo{Digest: s.digest}, s.report, s.digest != "", nil
}

func (s *storedReports) PeerDigest(_ context.Context, node string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers[node] == nil {
		return "", nil
	}
	return digestOfWeb2, nil
}

func (s *storedReports) UpsertPeerReport(_ context.Context, node, _, _ string, report []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peers[node] = report
	return nil
}

func (s *storedReports) RemovePeer(_ context.Context, node string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.peers, node)
	return nil
}

func (s *storedReports) of(node string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peers[node]
}

// oneOther is a group with one other gateway, web-2, that answers with answer.
type oneOther struct {
	cluster.OtherGateways
	answer  func(question []byte) ([]byte, error)
	asked   int
	told    [][]byte
	members []cluster.ExchangeMember
}

func (o *oneOther) Removed() bool { return false }

func (o *oneOther) Ask(_ context.Context, _, _ string, question []byte) ([]byte, error) {
	o.asked++
	return o.answer(question)
}

func (o *oneOther) Tell(_ context.Context, _ string, message []byte) {
	o.told = append(o.told, message)
}

func (o *oneOther) PeerName(id string) string { return id }

func (o *oneOther) Members() ([]cluster.ExchangeMember, error) { return o.members, nil }

var digestOfWeb2 = strings.Repeat("b", 64)

// TestReportComesOverOnce: a gateway fetches the report another one announces, and does not
// ask again for what it has.
func TestReportComesOverOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		web2 := &storedReports{digest: digestOfWeb2, report: []byte("the report of web-2")}
		sender := NewHostReportExchange(web2, slog.New(slog.DiscardHandler)).GroupExchange()
		web1 := &storedReports{peers: map[string][]byte{}}
		receiver := NewHostReportExchange(web1, slog.New(slog.DiscardHandler)).GroupExchange()

		fromWeb2 := &oneOther{}
		sender.Round(ctx, fromWeb2)
		sender.Round(ctx, fromWeb2)
		if len(fromWeb2.told) != 1 {
			t.Fatalf("%d announcements of one report within a minute", len(fromWeb2.told))
		}
		time.Sleep(hostCheckAnnounce)
		sender.Round(ctx, fromWeb2)
		if len(fromWeb2.told) != 2 {
			t.Fatal("a gateway that came later never hears of the report")
		}

		others := &oneOther{answer: func(q []byte) ([]byte, error) { return sender.Answers[askHostCheck](ctx, "web-1", q) }}
		for _, message := range fromWeb2.told {
			receiver.Hears[tellHostCheck](ctx, others, "web-2", message)
			synctest.Wait()
		}
		if got := web1.of("web-2"); !bytes.Equal(got, web2.report) || others.asked != 1 {
			t.Errorf("stored %q after %d questions", got, others.asked)
		}
	})
}

// TestReportIsRefused: what is no gzip or too large when unpacked is not stored, and an
// older digest gets no report.
func TestReportIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		tooLarge, err := gzipHostCheck(make([]byte, contract.MaxHostReportBytes+1))
		if err != nil {
			t.Fatal(err)
		}
		announced, _ := json.Marshal(servercheck.HostReportInfo{Digest: digestOfWeb2})
		for _, answer := range [][]byte{nil, []byte("no gzip"), tooLarge} {
			reports := &storedReports{peers: map[string][]byte{}}
			exchange := NewHostReportExchange(reports, slog.New(slog.DiscardHandler)).GroupExchange()
			exchange.Hears[tellHostCheck](ctx, &oneOther{answer: func([]byte) ([]byte, error) { return answer, nil }}, "web-2", announced)
			synctest.Wait()
			if got := reports.of("web-2"); got != nil {
				t.Errorf("an answer of %d bytes is stored", len(answer))
			}
		}

		sender := NewHostReportExchange(&storedReports{digest: digestOfWeb2, report: []byte("new")}, slog.New(slog.DiscardHandler)).GroupExchange()
		older, _ := json.Marshal(hostCheckAsk{Digest: strings.Repeat("a", 64)})
		if out, err := sender.Answers[askHostCheck](ctx, "web-1", older); err != nil || len(out) != 0 {
			t.Errorf("the answer for an older digest: %d bytes, %v", len(out), err)
		}
	})
}

// TestReportOfARemovedGatewayGoes, and that of a member that is only away stays.
func TestReportOfARemovedGatewayGoes(t *testing.T) {
	t.Parallel()
	reports := &storedReports{peers: map[string][]byte{"web-2": []byte("x"), "web-3": []byte("x")}}
	others := &oneOther{members: []cluster.ExchangeMember{{ID: "web-1", Self: true}, {ID: "web-2", Removed: true}, {ID: "web-3"}}}
	NewHostReportExchange(reports, slog.New(slog.DiscardHandler)).GroupExchange().Round(t.Context(), others)
	if reports.of("web-2") != nil || reports.of("web-3") == nil {
		t.Errorf("left: %v", reports.peers)
	}
}
