package for_cluster

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

const (
	tellHostCheck     = "host_check"
	askHostCheck      = "host_check"
	hostCheckAnnounce = 60 * time.Second
	hostCheckLook     = 2 * time.Second
)

// Host-check answers that are warnings, not values: a peer report that is
// not readable gzip or exceeds contract.MaxHostReportBytes is dropped.
var (
	errHostCheckGzip      = errors.New("cluster: peer host check not valid gzip")
	errHostCheckOversized = errors.New("cluster: peer host check oversized or unreadable")
)

// HostReportExchange brings the newest report of each gateway to the others (FEAT-15,
// FEAT-16, contracts/cluster.md 14a).
//
// Each gateway announces the SHA-256 digest of its report, and the others fetch the gzipped
// report when the digest is another one than they have. So idle traffic is near zero, and the
// last report of a gateway that is gone stays visible.
//
// Every config has one of its own: after a reload the digest is announced once more, and
// nobody fetches what it has.
type HostReportExchange struct {
	// dependencies
	reports HostReports
	log     *slog.Logger

	// state
	mu       sync.Mutex // around inFlight
	inFlight map[string]bool
	last     string // the digest announced last, and when; Round alone uses both
	said     time.Time
}

// HostReports are the stored reports, that of this server and those of the other gateways.
type HostReports interface {
	servercheck.HostReports
	// PeerDigest returns the digest of the stored report of another gateway,
	// "" without one.
	PeerDigest(ctx context.Context, node string) (string, error)
	// UpsertPeerReport checks and stores the report of another gateway.
	UpsertPeerReport(ctx context.Context, node, hostname, digest string, report []byte) error
	// RemovePeer drops what is stored of a gateway that left the group.
	RemovePeer(ctx context.Context, node string) error
}

type hostCheckAsk struct {
	Digest string `json:"digest"`
}

func NewHostReportExchange(reports HostReports, log *slog.Logger) *HostReportExchange {
	return &HostReportExchange{reports: reports, log: log, inFlight: map[string]bool{}}
}

func (h *HostReportExchange) GroupExchange() cluster.GroupExchange {
	return cluster.GroupExchange{
		Name: "cluster-hostcheck",
		Answers: map[string]func(context.Context, string, []byte) ([]byte, error){
			askHostCheck: h.answer,
		},
		Hears: map[string]func(context.Context, cluster.OtherGateways, string, []byte){
			tellHostCheck: h.hear,
		},
		Every: hostCheckLook,
		Round: h.round,
	}
}

// answer hands out the gzipped local report, but only when its digest is the one the
// other gateway named: it hears of a newer one by itself.
func (h *HostReportExchange) answer(ctx context.Context, _ string, question []byte) ([]byte, error) {
	var q hostCheckAsk
	if err := json.Unmarshal(question, &q); err != nil {
		return nil, err
	}
	info, raw, ok, err := h.reports.LocalReportRaw(ctx)
	if err != nil || !ok || info.Digest != q.Digest {
		return []byte{}, nil
	}
	return gzipHostCheck(raw)
}

// hear fetches the report of a gateway that announced another digest than the stored one.
func (h *HostReportExchange) hear(ctx context.Context, others cluster.OtherGateways, from string, message []byte) {
	var in servercheck.HostReportInfo
	if json.Unmarshal(message, &in) != nil || len(in.Digest) != 64 {
		return
	}
	if !h.newerDigest(ctx, from, in.Digest) || !h.markInFlight(from) {
		return
	}
	go func() {
		defer h.clearInFlight(from)
		h.pull(ctx, others, from, in.Digest, in.Hostname)
	}()
}

// newerDigest reports whether digest names a report other than the one
// already stored for the peer.
func (h *HostReportExchange) newerDigest(ctx context.Context, from, digest string) bool {
	have, err := h.reports.PeerDigest(ctx, from)
	return err == nil && have != digest
}

// markInFlight claims the pull of the peer and reports whether it claimed it
// or another pull of the same peer was still running.
func (h *HostReportExchange) markInFlight(from string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inFlight[from] {
		return false
	}
	h.inFlight[from] = true
	return true
}

// clearInFlight releases the claim of the peer after its pull finished.
func (h *HostReportExchange) clearInFlight(from string) {
	h.mu.Lock()
	delete(h.inFlight, from)
	h.mu.Unlock()
}

// pull asks the peer for its report of the announced digest and stores it.
func (h *HostReportExchange) pull(ctx context.Context, others cluster.OtherGateways, from, digest, hostname string) {
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	q, _ := json.Marshal(hostCheckAsk{Digest: digest})
	gz, err := others.Ask(actx, from, askHostCheck, q)
	cancel()
	if err != nil || len(gz) == 0 {
		return
	}
	raw, err := readPeerHostCheck(gz)
	if err != nil {
		msg := errHostCheckOversized.Error()
		if errors.Is(err, errHostCheckGzip) {
			msg = errHostCheckGzip.Error()
		}
		ratelog.Warn(h.log, msg, "from", others.PeerName(from), "err", err)
		return
	}
	name := others.PeerName(from)
	if name == "" {
		name = hostname
	}
	if err := h.reports.UpsertPeerReport(ctx, from, name, digest, raw); err != nil {
		ratelog.Warn(h.log, "cluster: peer host check refused", "from", others.PeerName(from), "err", err)
	}
}

func (h *HostReportExchange) round(ctx context.Context, others cluster.OtherGateways) {
	if others.Removed() {
		return
	}
	h.dropRemoved(ctx, others)
	h.announceLocal(ctx, others)
}

// announceLocal tells the peers the digest of the local report when it
// changed, or when the last announce is older than the announce window.
func (h *HostReportExchange) announceLocal(ctx context.Context, others cluster.OtherGateways) {
	info, _, ok, err := h.reports.LocalReportRaw(ctx)
	if err != nil || !ok {
		return
	}
	if info.Digest == h.last && time.Since(h.said) < hostCheckAnnounce {
		return
	}
	body, err := json.Marshal(info)
	if err != nil {
		return
	}
	h.last, h.said = info.Digest, time.Now()
	others.Tell(ctx, tellHostCheck, body)
}

// dropRemoved drops the stored reports of peers that left the cluster.
func (h *HostReportExchange) dropRemoved(ctx context.Context, others cluster.OtherGateways) {
	members, err := others.Members()
	if err != nil {
		return
	}
	for _, m := range members {
		if m.Removed && !m.Self {
			_ = h.reports.RemovePeer(ctx, m.ID)
		}
	}
}

// gzipHostCheck compresses a local report for the mesh answer.
func gzipHostCheck(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// readPeerHostCheck unpacks a gzipped peer report and bounds its size. The
// error names the fault of the report; the underlying cause of gzip.NewReader
// or io.ReadAll stays with it for the log.
func readPeerHostCheck(gz []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHostCheckGzip, err)
	}
	raw, err := io.ReadAll(io.LimitReader(gr, contract.MaxHostReportBytes+1))
	_ = gr.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHostCheckOversized, err)
	}
	if len(raw) > contract.MaxHostReportBytes {
		return nil, errHostCheckOversized
	}
	return raw, nil
}
