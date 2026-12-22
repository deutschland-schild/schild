package impl

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// listener is the listener of one config. The lock of the switch guards it.
type listener struct {
	ln  net.Listener
	srv *http.Server
	// lastErr says why it is closed although the agent API is on.
	lastErr string
}

// anyInterfaceEnv lets the agent API listen on every interface where schild
// does not see that it runs in a container.
const anyInterfaceEnv = "SCHILD_AGENT_API_ANY_INTERFACE"

// errAnyInterface: 0.0.0.0 is for a container that publishes the port on the
// loopback of its host. On a host it would open the API to the network over
// plain HTTP, so the listener stays closed there.
var errAnyInterface = errors.New("agent_api.listen names every interface, which schild opens in a container only: use 127.0.0.1, or set " + anyInterfaceEnv + "=1 if the port is not reachable from outside")

// Start writes the call log and, with the switch on, opens the listener. A port
// in use is logged and never stops the gateway.
func (s *AgentAPIService) Start() {
	if s.core.Listen == nil {
		return
	}
	s.stopLog = s.core.Loop("agent-api-log", s.Run)
	s.toggle.mu.Lock()
	defer s.toggle.mu.Unlock()
	s.toggle.serving = s
	if !s.toggle.on(s) {
		s.log.Info("agent API off", "source", s.toggle.source(s))
		return
	}
	if err := s.listener.open(s); err != nil {
		s.log.Error("agent API listener not started (request handling is not affected)", "addr", s.cfg().AgentAPI.Listen, "err", err)
	}
}

// EndCalls waits for the calls that run (modules.AnswersCalls), without the lock:
// a call may ask for the switch.
func (s *AgentAPIService) EndCalls(ctx context.Context) {
	s.endWaiting()
	s.toggle.mu.Lock()
	srv := s.listener.srv
	s.toggle.mu.Unlock()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
}

// Stop ends the listener. Calls on their way get their answer; those that wait
// for something new, streams and `schild firewall run`, end at once and call
// again.
func (s *AgentAPIService) Stop() {
	s.endWaiting()
	s.toggle.mu.Lock()
	if s.toggle.serving == s {
		s.toggle.serving = nil
	}
	if l := &s.listener; l.srv != nil {
		modules.StopServer(l.ln, l.srv)
		l.ln, l.srv = nil, nil
	}
	s.toggle.mu.Unlock()
	if s.stopLog != nil {
		s.stopLog()
		s.stopLog = nil
	}
}

func (s *AgentAPIService) endWaiting() { s.stopOnce.Do(func() { close(s.stopping) }) }

// open binds the address before it returns, so a port in use is an error here
// and not a line in the log.
func (l *listener) open(s *AgentAPIService) error {
	if l.srv != nil {
		return nil
	}
	addr := s.cfg().AgentAPI.Listen
	if anyInterface(addr) && !inContainer() && os.Getenv(anyInterfaceEnv) != "1" {
		l.lastErr = errAnyInterface.Error()
		return errAnyInterface
	}
	ln, err := s.core.Listen(addr)
	if err != nil {
		l.lastErr = err.Error()
		return err
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(addr), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	l.ln, l.srv, l.lastErr = ln, srv, ""
	go func() {
		err := srv.Serve(ln)
		select {
		case <-s.stopping:
			return
		default:
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("agent API listener stopped (request handling is not affected)", "addr", addr, "err", err)
		}
	}()
	s.log.Info("agent API listening (bearer tokens from `schild token add`)", "addr", addr, "openapi", "http://"+addr+"/agent/v0/openapi.json")
	return nil
}

// close ends every call on its way too: who switches the agent API off wants
// it off now.
func (l *listener) close(log *slog.Logger) {
	if l.srv == nil {
		return
	}
	_ = l.srv.Close()
	l.ln, l.srv, l.lastErr = nil, nil, ""
	log.Info("agent API closed")
}

func anyInterface(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// inContainer: Docker, Podman or Kubernetes.
func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}
