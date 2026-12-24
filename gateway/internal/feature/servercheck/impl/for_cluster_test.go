//go:build !release

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/deutschland-schild/schild/contract"
	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/host_check"
)

// The ids of two other gateways in their group.
var idOfWeb2, idOfWeb3 = "n-" + strings.Repeat("2", 32), "n-" + strings.Repeat("3", 32)

// writeLocalReport puts a report of `schild check` on this server into the report directory.
func writeLocalReport(t *testing.T, g *testGW, at time.Time) []byte {
	t.Helper()
	r := host_check.Run(t.Context(), fixtureEnv(at), host_check.Options{Role: hc.RoleGateway})
	report, err := host_check.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host_check.WriteReport(g.settings.ReportDir, r, report, 30); err != nil {
		t.Fatal(err)
	}
	return report
}

// reportOf is the stored report of another gateway, nil for none.
func reportOf(t *testing.T, g *testGW, node string) []byte {
	t.Helper()
	report, err := g.newestReport(t.Context(), node)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func groupExchangeOf(g *testGW) cluster.GroupExchange {
	return newHostReportExchange(g.HostInventory, slog.New(slog.DiscardHandler)).GroupExchange()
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

// TestReportComesOverOnce: a gateway fetches the report another one announces, and does not
// ask again for what it has.
func TestReportComesOverOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		web1, web2 := newGW(t, "web-1", time.Now(), 30), newGW(t, "web-2", time.Now(), 30)
		report := writeLocalReport(t, web2, time.Now())
		sender, receiver := groupExchangeOf(web2), groupExchangeOf(web1)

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
			receiver.Hears[tellHostCheck](ctx, others, idOfWeb2, message)
			synctest.Wait()
		}
		if got := reportOf(t, web1, idOfWeb2); !bytes.Equal(got, report) || others.asked != 1 {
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
		announced, _ := json.Marshal(hostReportInfo{Digest: strings.Repeat("b", 64)})
		for _, answer := range [][]byte{nil, []byte("no gzip"), tooLarge} {
			web1 := newGW(t, "web-1", time.Now(), 30)
			others := &oneOther{answer: func([]byte) ([]byte, error) { return answer, nil }}
			groupExchangeOf(web1).Hears[tellHostCheck](ctx, others, idOfWeb2, announced)
			synctest.Wait()
			if got := reportOf(t, web1, idOfWeb2); got != nil || others.asked != 1 {
				t.Errorf("an answer of %d bytes is stored, after %d questions", len(answer), others.asked)
			}
		}
		// The store refuses them as well, so what the exchange itself says of them counts.
		if _, err := readPeerHostCheck([]byte("no gzip")); !errors.Is(err, errHostCheckGzip) {
			t.Errorf("no gzip: %v", err)
		}
		if _, err := readPeerHostCheck(tooLarge); !errors.Is(err, errHostCheckOversized) {
			t.Errorf("too large when unpacked: %v", err)
		}

		web2 := newGW(t, "web-2", time.Now(), 30)
		writeLocalReport(t, web2, time.Now())
		sender := groupExchangeOf(web2)
		older, _ := json.Marshal(hostCheckAsk{Digest: strings.Repeat("a", 64)})
		if out, err := sender.Answers[askHostCheck](ctx, "web-1", older); err != nil || len(out) != 0 {
			t.Errorf("the answer for an older digest: %d bytes, %v", len(out), err)
		}
	})
}

// TestReportOfARemovedGatewayGoes, and that of a member that is only away stays.
func TestReportOfARemovedGatewayGoes(t *testing.T) {
	t.Parallel()
	web1 := newGW(t, "web-1", time.Now(), 30)
	for _, id := range []string{idOfWeb2, idOfWeb3} {
		report, err := host_check.Marshal(host_check.Run(t.Context(), fixtureEnv(time.Now()), host_check.Options{Role: hc.RoleGateway}))
		if err != nil {
			t.Fatal(err)
		}
		if err := web1.UpsertPeerReport(t.Context(), id, "", "", report); err != nil {
			t.Fatal(err)
		}
	}
	others := &oneOther{members: []cluster.ExchangeMember{{ID: "n-" + strings.Repeat("1", 32), Self: true}, {ID: idOfWeb2, Removed: true}, {ID: idOfWeb3}}}
	groupExchangeOf(web1).Round(t.Context(), others)
	if left := reportOf(t, web1, idOfWeb2); left != nil || reportOf(t, web1, idOfWeb3) == nil {
		t.Errorf("left of the removed gateway: %d bytes", len(left))
	}
}
