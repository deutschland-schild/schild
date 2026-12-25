// Package controltest answers host commands in tests that run no Caddy.
package controltest

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// Serve answers the host commands of dataDir with h, as the admin module of
// gateway/caddyplugin does, until the test ends or the server is closed.
func Serve(t testing.TB, dataDir string, h host_commands.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("unix", host_commands.SocketPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+host_commands.Route, func(w http.ResponseWriter, r *http.Request) {
		if err := host_commands.Answer(w, r, h); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}
