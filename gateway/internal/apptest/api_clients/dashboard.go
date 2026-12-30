//go:build !release

package api_clients

import (
	"bytes"
	"encoding/json"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"io"
	"net/http"
	"net/http/cookiejar"
	"testing"
	"time"
)

// DashClient is a browser on the real listener of the dashboard.
type DashClient struct {
	t    *testing.T
	Http *http.Client
	csrf string
}

func NewDashClient(t *testing.T) *DashClient {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &DashClient{t: t, Http: &http.Client{Jar: jar, Transport: &http.Transport{}, Timeout: 20 * time.Second}}
	t.Cleanup(c.Http.CloseIdleConnections)
	return c
}

// call returns the status 0 when nobody listens.
func (c *DashClient) Call(method, addr, path string, body any) (int, string) {
	c.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, "http://"+addr+"/api/v0"+path, bytes.NewReader(b))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", c.csrf)
	resp, err := c.Http.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var se dashboardtest.DashboardSession
	if json.Unmarshal(raw, &se) == nil && se.CSRFToken != "" {
		c.csrf = se.CSRFToken
	}
	return resp.StatusCode, string(raw)
}
