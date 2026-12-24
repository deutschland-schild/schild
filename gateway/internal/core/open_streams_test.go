//go:build !release

package core_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A WebSocket stays open over a reload, and /metrics says that it runs on the config
// before. A reverse_proxy with a stream_close_delay of its own keeps that one: its
// WebSocket ends when the delay is over. (AC-15 of RFC-0174)
func TestAWebSocketOutlivesAReload(t *testing.T) {
	echo := strings.TrimPrefix(webSocketEcho(t).URL, "http://")
	sites := groupCaddyfile +
		"\nhttp://chat.example:{port} {\n\tschild\n\treverse_proxy " + echo + "\n}\n" +
		"\nhttp://short.example:{port} {\n\tschild\n\treverse_proxy " + echo + " {\n\t\tstream_close_delay 300ms\n\t}\n}\n"
	b := startReloadBench(t, sites)
	chat, short := b.webSocket("chat.example"), b.webSocket("short.example")
	b.waitForStreams("chat.example", 1, 0, 0)
	b.waitForStreams("short.example", 1, 0, 0)

	b.load(sites + sentSite)
	if !b.served("sent.example") {
		t.Fatal("the reload changed nothing")
	}
	b.waitForStreams("chat.example", 1, 1, 0)
	b.waitForStreams("short.example", 0, 0, 1)
	if _, err := io.ReadAll(short); err != nil {
		t.Fatalf("the WebSocket with a delay of its own did not end: %v", err)
	}
	for _, line := range []string{"one\n", "two\n"} {
		if got, err := chat.echo(line); err != nil || got != line {
			t.Fatalf("the WebSocket did not outlive the reload: %q, %v", got, err)
		}
	}
	// A new one runs on the new config.
	if got, err := b.webSocket("chat.example").echo("three\n"); err != nil || got != "three\n" {
		t.Fatalf("a WebSocket after the reload: %q, %v", got, err)
	}
	b.waitForStreams("chat.example", 2, 1, 0)
	_ = chat.Close()
	b.waitForStreams("chat.example", 1, 0, 0)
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

type testWebSocket struct {
	net.Conn
	r *bufio.Reader
}

func (s testWebSocket) Read(b []byte) (int, error) { return s.r.Read(b) }

func (s testWebSocket) echo(line string) (string, error) {
	if _, err := io.WriteString(s.Conn, line); err != nil {
		return "", err
	}
	return s.r.ReadString('\n')
}

func (b *reloadBench) webSocket(host string) testWebSocket {
	b.t.Helper()
	conn, err := net.Dial("tcp", b.IngressAddr)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /chat HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0\r\nAccept: */*\r\n\r\n", host); err != nil {
		b.t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		b.t.Fatalf("no WebSocket for %s: %v, %v", host, resp, err)
	}
	return testWebSocket{Conn: conn, r: r}
}

// waitForStreams reads /metrics until it has these numbers for website.
func (b *reloadBench) waitForStreams(website string, open, onReplacedConfig, endedByReload int) {
	b.t.Helper()
	b.WaitFor(fmt.Sprintf("the streams of %s are %d, %d, %d", website, open, onReplacedConfig, endedByReload), func() bool {
		resp, err := http.Get("http://" + b.MetricsAddr + "/metrics")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		text, err := io.ReadAll(resp.Body)
		number := func(name string) int {
			_, value, _ := strings.Cut(string(text), fmt.Sprintf("\n%s{website=%q} ", name, website))
			var n int
			_, _ = fmt.Sscan(value, &n) // 0 when it is not there yet
			return n
		}
		return err == nil && number("schild_streams_open") == open && number("schild_streams_on_replaced_config") == onReplacedConfig &&
			number("schild_streams_ended_by_reload_total") == endedByReload
	})
}
