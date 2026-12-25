//go:build !release

package test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/reload_bench"
)

// A WebSocket stays open over a reload, and /metrics says that it runs on the config
// before. A reverse_proxy with a stream_close_delay of its own keeps that one: its
// WebSocket ends when the delay is over. (AC-15 of RFC-0174)
func TestAWebSocketOutlivesAReload(t *testing.T) {
	echo := strings.TrimPrefix(webSocketEcho(t).URL, "http://")
	sites := reload_bench.GroupCaddyfile +
		"\nhttp://chat.example:{port} {\n\tschild\n\treverse_proxy " + echo + "\n}\n" +
		"\nhttp://short.example:{port} {\n\tschild\n\treverse_proxy " + echo + " {\n\t\tstream_close_delay 300ms\n\t}\n}\n"
	b := reload_bench.StartReloadBench(t, sites)
	chat, short := b.WebSocket("chat.example"), b.WebSocket("short.example")
	b.WaitForStreams("chat.example", 1, 0, 0)
	b.WaitForStreams("short.example", 1, 0, 0)

	b.Load(sites + reload_bench.SentSite)
	if !b.Served("sent.example") {
		t.Fatal("the reload changed nothing")
	}
	b.WaitForStreams("chat.example", 1, 1, 0)
	b.WaitForStreams("short.example", 0, 0, 1)
	if _, err := io.ReadAll(short); err != nil {
		t.Fatalf("the WebSocket with a delay of its own did not end: %v", err)
	}
	for _, line := range []string{"one\n", "two\n"} {
		if got, err := chat.Echo(line); err != nil || got != line {
			t.Fatalf("the WebSocket did not outlive the reload: %q, %v", got, err)
		}
	}
	// A new one runs on the new config.
	if got, err := b.WebSocket("chat.example").Echo("three\n"); err != nil || got != "three\n" {
		t.Fatalf("a WebSocket after the reload: %q, %v", got, err)
	}
	b.WaitForStreams("chat.example", 2, 1, 0)
	_ = chat.Close()
	b.WaitForStreams("chat.example", 1, 0, 0)
}

// webSocketEcho switches the protocol and returns every line.
func webSocketEcho(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(conn, rw)
	}))
	t.Cleanup(srv.Close)
	return srv
}
