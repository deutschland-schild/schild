package impl

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
)

// Peer server-check replication across the cluster (FEAT-15, FEAT-16, contracts/cluster.md 14a).
// Each gateway announces the SHA-256 digest of its newest local host-check report
// on POST /mesh/v0/tell (kind host_check) and serves the gzipped report on
// POST /mesh/v0/ask (kind host_check). Peers pull only when the digest changed,
// so idle traffic is near zero and an unreachable node's last report stays visible.
//
// The reports lie in a module (servercheck.HostReports). A reload makes it anew, so
// every step asks for the one that runs.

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

type hostCheckAsk struct {
	Digest string `json:"digest"`
}

// hostCheckReplicator is the state the group host-check replication keeps
// across its mesh callbacks and its background loop: the mutex guarding the
// pulls in flight and the last digest announced to the peers.
type hostCheckReplicator struct {
	state    *ClusterState
	node     *mesh.Node
	mu       sync.Mutex
	inFlight map[string]bool
	last     string
	said     time.Time
}

func (s *ClusterState) startGroupHostCheck(ctx context.Context) {
	h := &hostCheckReplicator{
		state:    s,
		node:     s.node,
		inFlight: map[string]bool{},
	}
	h.serve(ctx)
	h.announce(ctx)
	h.loop(ctx)
}

// serve answers the mesh question of a peer: the gzipped local report, but
// only when its digest is the one the peer named.
func (h *hostCheckReplicator) serve(ctx context.Context) {
	h.node.OnAsk(askHostCheck, func(_ string, body []byte) ([]byte, error) {
		var q hostCheckAsk
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		raw, ok := h.answer(ctx, q.Digest)
		if !ok {
			return []byte{}, nil
		}
		return gzipHostCheck(raw)
	})
}

// answer returns the raw local report when it exists and its digest is the
// one asked for; the mesh question is then answered with the gzipped report.
func (h *hostCheckReplicator) answer(ctx context.Context, digest string) ([]byte, bool) {
	reports, ok := h.state.hostReports()
	if !ok {
		return nil, false
	}
	info, raw, ok, err := reports.LocalReportRaw(ctx)
	if err != nil || !ok || info.Digest != digest {
		return nil, false
	}
	return raw, true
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

// announce handles the mesh announcement of a peer: when the digest it
// names is not the one already stored, the peer's report is pulled.
func (h *hostCheckReplicator) announce(ctx context.Context) {
	h.node.OnTell(tellHostCheck, func(from string, body []byte) {
		var in servercheck.HostReportInfo
		if json.Unmarshal(body, &in) != nil || len(in.Digest) != 64 {
			return
		}
		if !h.newerDigest(ctx, from, in.Digest) || !h.markInFlight(from) {
			return
		}
		go func() {
			defer h.clearInFlight(from)
			h.pull(ctx, from, in.Digest, in.Hostname)
		}()
	})
}

// newerDigest reports whether digest names a report other than the one
// already stored for the peer.
func (h *hostCheckReplicator) newerDigest(ctx context.Context, from, digest string) bool {
	reports, ok := h.state.hostReports()
	if !ok {
		return false
	}
	have, err := reports.PeerDigest(ctx, from)
	return err == nil && have != digest
}

// markInFlight claims the pull of the peer and reports whether it claimed it
// or another pull of the same peer was still running.
func (h *hostCheckReplicator) markInFlight(from string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inFlight[from] {
		return false
	}
	h.inFlight[from] = true
	return true
}

// clearInFlight releases the claim of the peer after its pull finished.
func (h *hostCheckReplicator) clearInFlight(from string) {
	h.mu.Lock()
	delete(h.inFlight, from)
	h.mu.Unlock()
}

// pull asks the peer for its report of the announced digest and stores it.
func (h *hostCheckReplicator) pull(ctx context.Context, from, digest, hostname string) {
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	q, _ := json.Marshal(hostCheckAsk{Digest: digest})
	gz, err := h.node.Ask(actx, from, askHostCheck, q)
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
		ratelog.Warn(h.state.core.Log, msg, "from", h.node.PeerName(from), "err", err)
		return
	}
	name := h.node.PeerName(from)
	if name == "" {
		name = hostname
	}
	reports, ok := h.state.hostReports()
	if !ok {
		return
	}
	if err := reports.UpsertPeerReport(ctx, from, name, digest, raw); err != nil {
		ratelog.Warn(h.state.core.Log, "cluster: peer host check refused", "from", h.node.PeerName(from), "err", err)
		return
	}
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

// loop announces the local digest on the mesh until ctx ends: only a changed
// digest or a new announce window sends a message.
func (h *hostCheckReplicator) loop(ctx context.Context) {
	h.state.loop("cluster-hostcheck", tick(hostCheckLook, func() {
		if h.node.Removed() {
			return
		}
		// Drop peer reports for members that left the cluster.
		h.dropRemoved(ctx)
		h.announceLocal(ctx)
	}))
}

// announceLocal tells the peers the digest of the local report when it
// changed, or when the last announce is older than the announce window.
func (h *hostCheckReplicator) announceLocal(ctx context.Context) {
	reports, ok := h.state.hostReports()
	if !ok {
		return
	}
	info, _, ok, err := reports.LocalReportRaw(ctx)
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
	h.node.Tell(ctx, tellHostCheck, body)
}

// dropRemoved drops the stored reports of peers that left the cluster.
func (h *hostCheckReplicator) dropRemoved(ctx context.Context) {
	reports, ok := h.state.hostReports()
	if !ok {
		return
	}
	st, err := h.node.Live()
	if err != nil || st == nil {
		return
	}
	for _, m := range st.Members {
		if m.Removed && !m.Self {
			_ = reports.RemovePeer(ctx, m.ID)
		}
	}
}

// hostReports is the module with the reports of the server check now; ok is
// false in a build without it.
func (s *ClusterState) hostReports() (m servercheck.HostReports, ok bool) {
	m, ok, err := modules.Find[servercheck.HostReports](s.core.Services())
	if err != nil {
		ratelog.Error(s.core.Log, "server check", "err", err)
	}
	return m, ok
}
