package demo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/deutschland-schild/schild/testlab/traffic/internal/req"
)

// Requests one Play has open at most. A slow website needs many at once.
const maxOpenRequests = 256

// Sender sends to the gateway on this machine and to nothing else: the connection itself refuses
// every other address, whatever a request, a redirect or a proxy of the environment says.
type Sender struct {
	gateway string
	client  *http.Client
}

func NewSender(gateway string) (*Sender, error) {
	if err := onlyLoopback("tcp", gateway, nil); err != nil {
		return nil, err
	}
	return &Sender{gateway: gateway, client: &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, Control: onlyLoopback}).DialContext,
			MaxIdleConnsPerHost: maxOpenRequests,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Play sends the steps, each after its pause and without waiting for the answers before it, and
// returns when every answer is there or ctx ends. Every answer is counted in tally.
func (s *Sender) Play(ctx context.Context, steps iter.Seq[Step], tally *Tally) {
	open := make(chan struct{}, maxOpenRequests)
	var answers sync.WaitGroup
	defer answers.Wait()
	for step := range steps {
		select {
		case <-ctx.Done():
			return
		case <-time.After(step.After):
		}
		open <- struct{}{}
		answers.Go(func() {
			defer func() { <-open }()
			status, incident, err := s.send(ctx, step.Request)
			if ctx.Err() == nil {
				tally.add(status, incident, err)
			}
		})
	}
}

func (s *Sender) send(ctx context.Context, r req.Request) (status int, incident string, err error) {
	// Without an address it would count as the proxy itself, which no protection looks at.
	if _, err := netip.ParseAddr(r.SrcIP); err != nil {
		return 0, "", fmt.Errorf("%s %s has no client address: %w", r.Method, r.Path, err)
	}
	httpReq, err := r.HTTPRequest(ctx, req.Target{BaseURL: "http://" + s.gateway, Host: r.Site})
	if err != nil {
		return 0, "", err
	}
	httpReq.Header.Set("X-Forwarded-For", r.SrcIP)
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Schild-Incident"), err
}

var errNotThisMachine = errors.New("the demo sends to this machine only")

// onlyLoopback is a net.Dialer.Control: address is the one after DNS.
func onlyLoopback(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotThisMachine, err)
	}
	if !to.Addr().Unmap().IsLoopback() {
		return fmt.Errorf("%w, not to %s", errNotThisMachine, address)
	}
	return nil
}

// Tally counts answers.
type Tally struct {
	mu        sync.Mutex
	statuses  map[int]int
	incidents int
	failed    int
	lastError error
}

func (t *Tally) add(status int, incident string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.failed++
		t.lastError = err
		return
	}
	if t.statuses == nil {
		t.statuses = map[int]int{}
	}
	t.statuses[status]++
	if incident != "" {
		t.incidents++
	}
}

func (t *Tally) Count(status int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statuses[status]
}

// Failed is how many requests got no answer, with the last reason.
func (t *Tally) Failed() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failed, t.lastError
}

func (t *Tally) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return fmt.Sprintf("answers by status %v, %d with an incident number, %d failed", t.statuses, t.incidents, t.failed)
}
