//go:build !release

package impl_test

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// TestPortalCLI: a portal key is created, narrowed, revoked and removed on
// the host; the store keeps its hash and never the key; every step is in
// the audit log.
func TestPortalCLI(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	cfg := filepath.Join(h.Dir, "schild.yaml")
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	now := time.Now()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := impl.RunPortal(append(args, "-config", cfg, "-data", data), &out, func() time.Time { return now })
		return out.String(), err
	}
	for name, args := range map[string][]string{
		"no website":                    {"add", "--allow", "traffic:read", "--label", "p"},
		"websites and all websites":     {"add", "--website", "shop.example", "--all-websites", "--allow", "traffic:read", "--label", "p"},
		"no capability":                 {"add", "--website", "shop.example", "--label", "p"},
		"an unknown capability":         {"add", "--website", "shop.example", "--allow", "admin", "--label", "p"},
		"no label":                      {"add", "--website", "shop.example", "--allow", "traffic:read"},
		"an expiry above a year":        {"add", "--website", "shop.example", "--allow", "traffic:read", "--label", "p", "--expires", "400d"},
		"a website id of another shape": {"add", "--website", "Shop Example", "--allow", "traffic:read", "--label", "p"},
	} {
		if out, err := run(args...); err == nil {
			t.Errorf("add with %s accepted: %s", name, out)
		}
	}
	out, err := run("add", "--website", "shop.example,blog.example", "--allow", "traffic:read", "--allow", "events:read,exceptions:write", "--label", "Portal")
	if err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`spk1_[A-Za-z0-9_-]{43}`).FindString(out)
	id := regexp.MustCompile(`pk_[0-9a-f]{12}`).FindString(out)
	if !contract.ValidKey(secret) || id != contract.KeyID(secret) {
		t.Fatalf("add: %s", out)
	}
	ctx := context.Background()
	raw, err := apptest.DatabaseOf(h.Gateway).Get(ctx, portal_api_keys.StoreKey)
	if err != nil || bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(secret[5:])) {
		t.Fatalf("the store holds the key: %v", err)
	}
	keys := portal_api_keys.NewStore(apptest.DatabaseOf(h.Gateway))
	k, err := keys.ByHash(ctx, contract.HashKey(secret))
	if err != nil || !k.Active(now) || !k.Covers("blog.example") || k.Covers("other.example") || len(k.Rights("shop.example")) != 3 || k.Rights("other.example") != nil {
		t.Fatalf("stored key: %+v %v", k, err)
	}
	if out, err := run("list"); err != nil || !strings.Contains(out, id) || !strings.Contains(out, "active") || strings.Contains(out, secret) {
		t.Errorf("list: %v\n%s", err, out)
	}
	// Rights of one website: fewer than the default, and back.
	if _, err := run("website", id, "--website", "other.example", "--allow", "traffic:read"); err == nil {
		t.Error("rights for a website the key does not hold accepted")
	}
	if _, err := run("website", id, "--website", "blog.example", "--allow", "traffic:read"); err != nil {
		t.Fatal(err)
	}
	if k, _ := keys.ByID(ctx, id); len(k.Rights("blog.example")) != 1 || len(k.Rights("shop.example")) != 3 {
		t.Errorf("own rights: %+v", k)
	}
	if _, err := run("website", id, "--website", "blog.example", "--default"); err != nil {
		t.Fatal(err)
	}
	if k, _ := keys.ByID(ctx, id); len(k.Rights("blog.example")) != 3 {
		t.Errorf("default rights: %+v", k)
	}
	// data-from: a bound per website.
	if _, err := run("data-from", "shop.example", "2099-01-01T00:00:00Z"); err == nil {
		t.Error("a bound in the future accepted")
	}
	if out, err := run("data-from", "shop.example", "now"); err != nil || !strings.Contains(out, "nothing before") {
		t.Errorf("data-from now: %v %s", err, out)
	}
	if out, err := run("data-from", "shop.example", "none"); err != nil || !strings.Contains(out, "no bound") {
		t.Errorf("data-from none: %v %s", err, out)
	}
	// Revoke, then prune only after an hour.
	if _, err := run("revoke", id); err != nil {
		t.Fatal(err)
	}
	if _, err := run("revoke", id); err == nil {
		t.Error("revoked twice")
	}
	if k, _ := keys.ByID(ctx, id); k.Active(now) || k.State(now) != "revoked" {
		t.Errorf("after revoke: %+v", k)
	}
	if out, _ := run("prune"); !strings.Contains(out, "removed 0") {
		t.Errorf("prune at once: %s", out)
	}
	now = now.Add(2 * time.Hour)
	if out, _ := run("prune"); !strings.Contains(out, "removed 1") {
		t.Errorf("prune after two hours: %s", out)
	}
	// Every step is in the audit log, without the key. The log of the
	// gateway reads audit.db and the outbox. The log of a command on the
	// host (audit_log.ForStore) reads the outbox alone, and the gateway moves
	// the entries out of it every ten seconds: read that way, the entries
	// of the first steps were gone when the move ran during the test.
	items, _, err := apptest.AuditLogOf(h.Gateway).List(ctx, audit_log.Filter{}, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range items {
		seen[e["action"].(string)] = true
	}
	for _, a := range []string{"portal_key.add", "portal_key.rights", "portal_key.revoke", "portal_key.remove", "website.data_from"} {
		if !seen[a] {
			t.Errorf("no audit entry %s (have %v)", a, seen)
		}
	}
}
