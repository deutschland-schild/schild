package internal

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/lib/own_listener"
)

// listener is the listener of one config. The lock of the switch guards it.
type listener struct {
	ln     net.Listener
	server *http.Server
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

// open binds the address before it returns, so a port in use is an error here
// and not a line in the log.
func (l *listener) open(s *AgentAPIService) error {
	if l.server != nil {
		return nil
	}
	addr := s.apiConfig.Listen
	if anyInterface(addr) && !inContainer() && os.Getenv(anyInterfaceEnv) != "1" {
		l.lastErr = errAnyInterface.Error()
		return errAnyInterface
	}
	ln, err := own_listener.Listen(addr)
	if err != nil {
		l.lastErr = err.Error()
		return err
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(addr), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	l.ln, l.server, l.lastErr = ln, srv, ""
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
	if l.server == nil {
		return
	}
	_ = l.server.Close()
	l.ln, l.server, l.lastErr = nil, nil, ""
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
