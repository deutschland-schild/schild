//go:build !release

package reload_bench

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type TestWebSocket struct {
	net.Conn
	r *bufio.Reader
}

func (s TestWebSocket) Read(b []byte) (int, error) { return s.r.Read(b) }

func (s TestWebSocket) Echo(line string) (string, error) {
	if _, err := io.WriteString(s.Conn, line); err != nil {
		return "", err
	}
	return s.r.ReadString('\n')
}

func (b *ReloadBench) WebSocket(host string) TestWebSocket {
	b.T.Helper()
	conn, err := net.Dial("tcp", b.IngressAddr)
	if err != nil {
		b.T.Fatal(err)
	}
	b.T.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /chat HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0\r\nAccept: */*\r\n\r\n", host); err != nil {
		b.T.Fatal(err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		b.T.Fatalf("no WebSocket for %s: %v, %v", host, resp, err)
	}
	return TestWebSocket{Conn: conn, r: r}
}

// waitForStreams reads /metrics until it has these numbers for website.
func (b *ReloadBench) WaitForStreams(website string, open, onReplacedConfig, endedByReload int) {
	b.T.Helper()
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
