//go:build !release

package caddyplugin

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// A gateway outside a group that gets SIGTERM ends within the grace period of 30 seconds,
// although a WebSocket over HTTP/2 is open: Caddy waits for it as for a running request.
// It needs a process of its own, because Caddy waits only when the process ends, and Go
// takes WebSockets over HTTP/2 only with http2xconnect=1. The site is without schild: the
// gate reads a request to its end first, and such a WebSocket has none. (AC-16 of RFC-0174)
func TestAStopEndsWithAnOpenWebSocket(t *testing.T) {
	if path := os.Getenv("SCHILD_TEST_NODE"); path != "" {
		runNode(t, path)
	}
	if testing.Short() {
		t.Skip("waits for the grace period of 30 seconds")
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
	t.Cleanup(backend.Close)
	s := writeIngress(t, "a.example.test")
	s.write(s.caddyfile, fmt.Sprintf("{\n\tauto_https off\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n}\nhttp://a.example.test:%s {\n\tschild off\n\treverse_proxy %s\n}\n",
		s.port, strings.TrimPrefix(backend.URL, "http://")))
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	caddyJSON := filepath.Join(s.dir, "caddy.json")
	s.write(caddyJSON, string(cfg))

	node := exec.Command(os.Args[0], "-test.run=^TestAStopEndsWithAnOpenWebSocket$")
	node.Env = append(os.Environ(), "SCHILD_TEST_NODE="+caddyJSON, "GODEBUG=http2xconnect=1")
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- node.Wait() }()
	t.Cleanup(func() { _ = node.Process.Kill() })
	waitTCP(t, s.addr, 60*time.Second)

	echo := webSocketOverHTTP2(t, s.addr, "a.example.test:"+s.port)
	echo("before")
	stopped := time.Now()
	if err := node.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	echo("while it stops")
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
	case <-time.After(45 * time.Second):
		t.Fatal("the gateway does not end")
	}
	if d := time.Since(stopped); d < 25*time.Second || d > 40*time.Second {
		t.Fatalf("the gateway ended after %v, want the grace period of 30s", d)
	}
}

// webSocketOverHTTP2 opens a WebSocket at addr as RFC 8441 says, without TLS. echo sends a
// text and waits until it came back.
func webSocketOverHTTP2(t *testing.T, addr, host string) (echo func(text string)) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	frames := http2.NewFramer(conn, bufio.NewReader(conn))
	frames.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := frames.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	next := func() http2.Frame {
		t.Helper()
		frame, err := frames.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	for { // the client may ask only after the server has said that it takes this
		if settings, ok := next().(*http2.SettingsFrame); ok && !settings.IsAck() {
			if v, ok := settings.Value(http2.SettingEnableConnectProtocol); !ok || v != 1 {
				t.Fatal("the server takes no WebSocket over HTTP/2")
			}
			break
		}
	}
	var header strings.Builder
	encoder := hpack.NewEncoder(&header)
	for _, field := range [][2]string{{":method", "CONNECT"}, {":protocol", "websocket"}, {":scheme", "http"}, {":path", "/chat"}, {":authority", host},
		{"sec-websocket-version", "13"}, {"accept", "*/*"}, {"user-agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"}} {
		_ = encoder.WriteField(hpack.HeaderField{Name: field[0], Value: field[1]})
	}
	if err := frames.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte(header.String()), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	for {
		if answer, ok := next().(*http2.MetaHeadersFrame); ok {
			if status := answer.PseudoValue("status"); status != "200" {
				t.Fatalf("no WebSocket over HTTP/2: %s", status)
			}
			break
		}
	}
	return func(text string) {
		t.Helper()
		if err := frames.WriteData(1, false, []byte(text)); err != nil {
			t.Fatal(err)
		}
		for got := ""; got != text; {
			if data, ok := next().(*http2.DataFrame); ok {
				got += string(data.Data())
			}
		}
	}
}
