package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/host/hosts"
	"github.com/deutschland-schild/schild/gateway/internal/platform/ratelog"
)

// Peer server-check replication across the cluster (MVP-38, D111, contracts/cluster.md 14a).
// Each gateway announces the SHA-256 digest of its newest local host-check report
// on POST /mesh/v0/tell (kind host_check) and serves the gzipped report on
// POST /mesh/v0/ask (kind host_check). Peers pull only when the digest changed,
// so idle traffic is near zero and an unreachable node's last report stays visible.

const (
	tellHostCheck     = "host_check"
	askHostCheck      = "host_check"
	hostCheckAnnounce = 60 * time.Second
	hostCheckLook     = 2 * time.Second
)

type hostCheckAsk struct {
	Digest string `json:"digest"`
}

func (a *App) startGroupHostCheck(ctx context.Context) {
	if a.Hosts == nil {
		return
	}
	node := a.Cluster
	node.OnAsk(askHostCheck, func(_ string, body []byte) ([]byte, error) {
		var q hostCheckAsk
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		info, raw, ok, err := a.Hosts.LocalReportRaw(ctx)
		if err != nil || !ok || info.Digest != q.Digest {
			return []byte{}, nil
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(raw); err != nil {
			return nil, err
		}
		if err := gz.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	})

	var mu sync.Mutex
	inFlight := map[string]bool{}

	node.OnTell(tellHostCheck, func(from string, body []byte) {
		var in hosts.PeerReportInfo
		if json.Unmarshal(body, &in) != nil || len(in.Digest) != 64 {
			return
		}
		have, err := a.Hosts.PeerDigest(ctx, from)
		if err != nil || have == in.Digest {
			return
		}
		mu.Lock()
		if inFlight[from] {
			mu.Unlock()
			return
		}
		inFlight[from] = true
		mu.Unlock()

		go func() {
			defer func() {
				mu.Lock()
				delete(inFlight, from)
				mu.Unlock()
			}()
			actx, cancel := context.WithTimeout(ctx, 15*time.Second)
			q, _ := json.Marshal(hostCheckAsk{Digest: in.Digest})
			gz, err := node.Ask(actx, from, askHostCheck, q)
			cancel()
			if err != nil || len(gz) == 0 {
				return
			}
			gr, err := gzip.NewReader(bytes.NewReader(gz))
			if err != nil {
				ratelog.Warn(a.log, "cluster: peer host check not valid gzip", "from", node.PeerName(from), "err", err)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(gr, contract.MaxHostReportBytes+1))
			_ = gr.Close()
			if err != nil || len(raw) > contract.MaxHostReportBytes {
				ratelog.Warn(a.log, "cluster: peer host check oversized or unreadable", "from", node.PeerName(from), "err", err)
				return
			}
			name := node.PeerName(from)
			if name == "" {
				name = in.Hostname
			}
			if err := a.Hosts.UpsertPeerReport(ctx, from, name, in.Digest, raw); err != nil {
				ratelog.Warn(a.log, "cluster: peer host check refused", "from", node.PeerName(from), "err", err)
				return
			}
		}()
	})

	var last string
	var said time.Time
	a.goLoop(ctx, "cluster-hostcheck", tick(hostCheckLook, func() {
		if node.Removed() {
			return
		}
		// Drop peer reports for members that left the cluster.
		if st, err := node.Live(); err == nil && st != nil {
			for _, m := range st.Members {
				if m.Removed && !m.Self {
					_ = a.Hosts.RemovePeer(ctx, m.ID)
				}
			}
		}
		info, _, ok, err := a.Hosts.LocalReportRaw(ctx)
		if err != nil || !ok {
			return
		}
		if info.Digest == last && time.Since(said) < hostCheckAnnounce {
			return
		}
		body, err := json.Marshal(info)
		if err != nil {
			return
		}
		last, said = info.Digest, time.Now()
		node.Tell(ctx, tellHostCheck, body)
	}))
}
