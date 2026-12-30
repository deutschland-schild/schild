// Package dashboard_api is a client of the dashboards of the gateway and the lab, for the programs
// of the test lab: first password, login, and any call below /api/v0.
package dashboard_api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to one dashboard API (/api/v0) with a session cookie and the
// CSRF token. Cookies are handled by hand: the dashboards mark them Secure
// (plain HTTP inside the test lab is not localhost), which Go's cookie jar
// would never send back over http.
type Client struct {
	name   string
	base   string // e.g. http://lab-a:8789
	cookie string // name=value
	csrf   string
	user   string
	hc     *http.Client
}

// NewClient returns a client without a session. name stands in its errors.
func NewClient(name, baseURL string) *Client {
	return &Client{name: name, base: strings.TrimRight(baseURL, "/"), hc: &http.Client{Timeout: 30 * time.Second}}
}

// ResponseError is a non-expected HTTP status with the problem body.
type ResponseError struct {
	Status int
	Body   string
}

func (e *ResponseError) Error() string { return fmt.Sprintf("HTTP %d: %.400s", e.Status, e.Body) }

// Do sends a JSON request below /api/v0 and decodes the answer into out.
// want lists accepted status codes (default 200/201/204).
func (c *Client) Do(method, path string, body, out any, want ...int) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+"/api/v0"+path, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if c.csrf != "" && method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	for _, received := range resp.Cookies() {
		if received.Value != "" && strings.HasPrefix(received.Name, "schild_") {
			c.cookie = received.Name + "=" + received.Value
		}
	}
	if len(want) == 0 {
		want = []int{200, 201, 204}
	}
	ok := false
	for _, w := range want {
		ok = ok || resp.StatusCode == w
	}
	if !ok {
		return resp.StatusCode, &ResponseError{resp.StatusCode, string(raw)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: decode: %w: %.300s", method, path, err, raw)
		}
	}
	return resp.StatusCode, nil
}

type session struct {
	Authenticated bool   `json:"authenticated"`
	FirstRun      bool   `json:"first_run"`
	User          string `json:"user"`
	CSRFToken     string `json:"csrf_token"`
	Via           string `json:"via"`
}

// LoginLab logs a named user into a lab dashboard.
func (c *Client) LoginLab(user, password string) error {
	var s session
	if _, err := c.Do("POST", "/auth/login", map[string]string{"user": user, "password": password}, &s); err != nil {
		return fmt.Errorf("%s: login %s: %w", c.name, user, err)
	}
	if !s.Authenticated || s.CSRFToken == "" {
		return fmt.Errorf("%s: login %s: no session", c.name, user)
	}
	c.csrf, c.user = s.CSRFToken, user
	return nil
}

// LoginGateway sets the first password with the setup code from the server
// log (first run) or logs in.
func (c *Client) LoginGateway(setupCode, password string) error {
	var s session
	if _, err := c.Do("GET", "/auth/session", nil, &s); err != nil {
		return fmt.Errorf("%s: session: %w", c.name, err)
	}
	if s.FirstRun {
		if setupCode == "" {
			return fmt.Errorf("%s: first run but no setup code", c.name)
		}
		if _, err := c.Do("POST", "/auth/setup", map[string]string{"setup_code": setupCode, "password": password}, &s); err != nil {
			return fmt.Errorf("%s: setup: %w", c.name, err)
		}
	} else if _, err := c.Do("POST", "/auth/login", map[string]string{"password": password}, &s); err != nil {
		return fmt.Errorf("%s: login: %w", c.name, err)
	}
	if !s.Authenticated || s.CSRFToken == "" {
		return fmt.Errorf("%s: no session after login", c.name)
	}
	c.csrf, c.user = s.CSRFToken, "admin"
	return nil
}
