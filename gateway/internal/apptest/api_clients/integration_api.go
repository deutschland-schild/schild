//go:build !release

package api_clients

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/integrationapi/integrationapitest"
	"github.com/deutschland-schild/schild/gateway/feature/integrationapi/portal_api_keys"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// Portal is a client of the integration API in a test.
type Portal struct {
	T    *testing.T
	Base string
	// called collects the operation ids the test called with success.
	Called map[string]bool
}

func (p *Portal) Do(method, path, token string, body any, hdr ...string) (int, string) {
	p.T.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, p.Base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.T.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// ok calls an operation and wants its status.
func (p *Portal) Ok(op string, want int, method, path, token string, body any) string {
	p.T.Helper()
	code, b := p.Do(method, path, token, body)
	if code != want {
		p.T.Fatalf("%s: %s %s: %d %s, want %d", op, method, path, code, b, want)
	}
	p.Called[op] = true
	return b
}

func (p *Portal) Session(key, website, actor string, caps ...string) string {
	p.T.Helper()
	b := p.Ok(integrationapitest.OperationOpenSession, 201, "POST", "/sessions", key, map[string]any{"website": website, "capabilities": caps, "actor": actor})
	var s integrationapitest.PortalSession
	if json.Unmarshal([]byte(b), &s) != nil || !strings.HasPrefix(s.Token, contract.SessionPrefix) {
		p.T.Fatalf("openSession: %s", b)
	}
	return s.Token
}

// AddPortalKey stores a portal key as `schild portal add` does.
func AddPortalKey(t *testing.T, h *apptest.Harness, label string, websites []string, allow ...string) (string, string) {
	t.Helper()
	secret := contract.NewKey()
	now := time.Now()
	k := portal_api_keys.Key{ID: contract.KeyID(secret), Hash: contract.HashKey(secret), SignKey: base64.StdEncoding.EncodeToString(contract.NewSignKey()),
		Label: label, Websites: websites, Allow: allow, Created: portal_api_keys.FormatTime(now), Expires: portal_api_keys.FormatTime(now.Add(24 * time.Hour))}
	err := portal_api_keys.NewStore(apptest.DatabaseOf(h.Gateway)).Update(context.Background(), func(list []portal_api_keys.Key) ([]portal_api_keys.Key, error) { return append(list, k), nil })
	if err != nil {
		t.Fatal(err)
	}
	return secret, k.ID
}

// IntegrationAPIOn are the module settings that open the integration API on addr.
func IntegrationAPIOn(addr string) map[string]string {
	return map[string]string{"integrationapi": fmt.Sprintf(`{"enabled": true, "listen": %q}`, addr)}
}
