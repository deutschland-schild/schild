//go:build !release

package test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf/waftest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// The own addresses of the gateway (table allowlist), through the
// dashboard: the first one, one on each gateway at the same moment, the
// removal down to the last one, and an address added after that on the
// other gateway. With it the logins: the user and the sessions the calls
// need (tables users and sessions).
func TestGroupSharesTheAllowlistDownToItsLastEntry(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user of web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	b.H.Login()

	add := func(g *group_of_gateways.GroupNode, ip string) string {
		t.Helper()
		code, body := g.H.API("POST", "/allowlist", map[string]any{"ip": ip, "label": "office", "level": "no_block", "ttl": "24h"})
		if code != http.StatusCreated {
			t.Fatalf("add %s on %s: %d %s", ip, g.Name, code, body)
		}
		var e struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(body, &e)
		return e.ID
	}
	del := func(g *group_of_gateways.GroupNode, id string) {
		t.Helper()
		if code, body := g.H.API("DELETE", "/allowlist/"+id, nil); code != http.StatusNoContent {
			t.Fatalf("delete %s on %s: %d %s", id, g.Name, code, body)
		}
	}
	passes := func(want bool, ips ...string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			for _, ip := range ips {
				if allowed(g, ip) != want {
					return false
				}
			}
			return true
		}
	}

	first := add(a, "198.51.100.20")
	tableOnBoth(t, nodes, "allowlist", "the first own address did not reach both gateways", passes(true, "198.51.100.20"))
	x, y := add(a, "198.51.100.21"), add(b, "198.51.100.22")
	tableOnBoth(t, nodes, "allowlist", "two own addresses added at the same moment do not pass on both gateways", passes(true, "198.51.100.20", "198.51.100.21", "198.51.100.22"))

	del(b, first)
	del(b, x)
	tableOnBoth(t, nodes, "allowlist", "the removal of two own addresses did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		return passes(false, "198.51.100.20", "198.51.100.21")(g) && passes(true, "198.51.100.22")(g)
	})
	del(a, y)
	tableOnBoth(t, nodes, "allowlist", "the removal of the last own address did not reach both gateways", passes(false, "198.51.100.22"))
	sameTable(t, nodes, "allowlist", "after the removal of the last own address")

	add(b, "198.51.100.23")
	tableOnBoth(t, nodes, "allowlist", "an own address added after the removal did not reach both gateways", passes(true, "198.51.100.23"))
	sameTable(t, nodes, "allowlist", "at the end")
	if !passes(false, "198.51.100.20", "198.51.100.21", "198.51.100.22")(a) || !passes(false, "198.51.100.20", "198.51.100.21", "198.51.100.22")(b) {
		t.Error("an own address that was removed passes again")
	}
}

// Editing an existing own address (PATCH /allowlist/{id}) replicates the
// updated IP, label, level, quiet flag and TTL to peer gateways and reloads
// their matchers.
func TestGroupSharesTheAllowlistEdit(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user of web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	b.H.Login()

	code, body := a.H.API("POST", "/allowlist", map[string]any{"ip": "198.51.100.40", "label": "office", "level": "no_block", "ttl": "24h"})
	if code != http.StatusCreated {
		t.Fatalf("add on web-1: %d %s", code, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &created)
	tableOnBoth(t, nodes, "allowlist", "initial allowlist entry did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		return allowed(g, "198.51.100.40")
	})

	// Edit the entry on web-2: change IP, label, upgrade to quiet bypass_waf, set TTL never.
	code, body = b.H.API("PATCH", "/allowlist/"+created.ID, map[string]any{
		"ip": "198.51.100.41", "label": "monitoring", "level": "bypass_waf", "confirm_bypass": true, "quiet": true, "ttl": "never",
	})
	if code != http.StatusOK {
		t.Fatalf("edit on web-2: %d %s", code, body)
	}
	tableOnBoth(t, nodes, "allowlist", "edited allowlist entry did not reach both gateways", func(g *group_of_gateways.GroupNode) bool {
		if allowed(g, "198.51.100.40") || !allowed(g, "198.51.100.41") {
			return false
		}
		e, err := apptest.DatabaseOf(g.H.Gateway).GetAllow(ctx, created.ID)
		return err == nil && e.IP == "198.51.100.41" && e.Label == "monitoring" && e.Level.String() == "bypass_waf" && e.Quiet && e.Expires.String() == "never"
	})
	sameTable(t, nodes, "allowlist", "after editing allowlist entry")
}

// The logins (tables users and sessions): a new password set on one gateway
// holds on the other and ends the sessions from before there too, and a
// session ended on one gateway (logout) is ended on the other.
func TestGroupSharesPasswordChangeAndLogout(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user of web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	b.H.Login()
	sameTable(t, nodes, "sessions", "after a login on each")
	// with reports whether a gateway takes the session of another one.
	with := func(of, on *group_of_gateways.GroupNode) bool {
		req, _ := http.NewRequest("GET", on.H.Dash.URL+"/api/v0/overview", nil)
		for _, c := range of.H.Client.Jar.Cookies(mustURL(of.H.Dash.URL)) {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	if !with(a, b) || !with(b, a) {
		t.Fatal("a session of one gateway does not hold on the other")
	}
	oldOfB := b.H.Client.Jar.Cookies(mustURL(b.H.Dash.URL))

	// A new password on web-1.
	const next = "ein-neues-langes-passwort"
	if code, body := a.H.API("POST", "/auth/password", map[string]string{"current_password": a.H.Password, "new_password": next}); code != http.StatusNoContent {
		t.Fatalf("change the password: %d %s", code, body)
	}
	sameTable(t, nodes, "users", "after a new password")
	sameTable(t, nodes, "sessions", "after a new password")
	// The session web-2 had is ended, on both.
	for _, on := range nodes {
		req, _ := http.NewRequest("GET", on.H.Dash.URL+"/api/v0/overview", nil)
		for _, c := range oldOfB {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("a session from before the new password still holds on %s", on.Name)
		}
	}
	// The new password signs in on web-2, the session of web-1 holds there.
	b.H.Password = next
	b.H.Login()
	if !with(a, b) {
		t.Error("the session that went on with the new password does not hold on web-2")
	}
	sameTable(t, nodes, "sessions", "after the login with the new password")
	a.H.WaitFor("the new session of web-2 holds on web-1", func() bool { return with(b, a) })

	// Logout on web-2: its session is ended on web-1 too.
	ended := b.H.Client.Jar.Cookies(mustURL(b.H.Dash.URL))
	if code, body := b.H.API("POST", "/auth/logout", nil); code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", code, body)
	}
	a.H.WaitFor("the session ended on web-2 is ended on web-1", func() bool {
		req, _ := http.NewRequest("GET", a.H.Dash.URL+"/api/v0/overview", nil)
		for _, c := range ended {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	sameTable(t, nodes, "sessions", "after a logout")
	if !with(a, a) || !with(a, b) {
		t.Error("the logout on web-2 ended the session of web-1")
	}
}

// The decisions on single rules (table rule_decisions), through the
// dashboard: a rule switched off, one more on each gateway at the same
// moment, every rule switched on again (the last row is gone), and a rule
// switched off after that on the other gateway. Each gateway builds its
// rules with what it took. A decision is not changed in place: a rule that
// is off stays as it is when it is switched off again.
func TestGroupSharesRuleDecisions(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	a.H.Login()
	b.H.WaitFor("web-2 knows the user of web-1", func() bool { return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx) })
	b.H.Login()
	set := func(g *group_of_gateways.GroupNode, rule string, disabled bool, note string) {
		t.Helper()
		if code, body := g.H.API("PATCH", "/rules/crs/"+rule, map[string]any{"disabled": disabled, "note": note}); code != http.StatusOK {
			t.Fatalf("rule %s on %s: %d %s", rule, g.Name, code, body)
		}
	}
	// off: the rule is switched off on a gateway, with this note.
	off := func(rule string, want bool, note string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			d, err := g.H.Module[*waftest.WAFService]().Rule(rules.RepoCRS, rule)
			if err != nil || (d.DisabledBy != (author.Kind{})) != want {
				return false
			}
			if !want {
				return true
			}
			for _, dec := range d.Decisions {
				if dec.Note == note {
					return true
				}
			}
			return false
		}
	}

	set(a, "941100", true, "editor")
	tableOnBoth(t, nodes, "rule_decisions", "the first decision on a rule did not reach both gateways", off("941100", true, "editor"))
	// One more on each gateway at the same moment.
	set(a, "942100", true, "import")
	set(b, "941160", true, "preview")
	tableOnBoth(t, nodes, "rule_decisions", "two decisions made at the same moment are not both on both gateways", func(g *group_of_gateways.GroupNode) bool {
		return off("942100", true, "import")(g) && off("941160", true, "preview")(g) && off("941100", true, "editor")(g)
	})
	sameTable(t, nodes, "rule_decisions", "after decisions on both")

	set(a, "941100", false, "")
	set(a, "941160", false, "")
	set(b, "942100", false, "")
	tableOnBoth(t, nodes, "rule_decisions", "the rules switched on again are not on on both gateways", func(g *group_of_gateways.GroupNode) bool {
		return off("941100", false, "")(g) && off("941160", false, "")(g) && off("942100", false, "")(g)
	})
	sameTable(t, nodes, "rule_decisions", "after the last decision was taken back")

	set(b, "941100", true, "again")
	tableOnBoth(t, nodes, "rule_decisions", "a decision made after that did not reach both gateways", off("941100", true, "again"))
	sameTable(t, nodes, "rule_decisions", "at the end")
}

// The tokens of agents (table agent_tokens) and the released senders (table
// ip_exceptions): a token made on one gateway is known on the other, and
// revoked on the other it is revoked on the first; one more on each gateway
// at the same moment, both stay. The same for a released sender.
func TestGroupSharesAgentTokensAndReleasedSenders(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	nodes := []*group_of_gateways.GroupNode{a, b}
	group_of_gateways.InService(t, nodes...)
	ctx := context.Background()
	token := func(g *group_of_gateways.GroupNode, label string) (id, hash string) {
		t.Helper()
		tok := contractapi.NewToken()
		now := time.Now().UTC()
		if err := apptest.DatabaseOf(g.H.Gateway).AddAgentToken(ctx, store.AgentToken{ID: contractapi.TokenID(tok), Hash: contractapi.HashToken(tok), Scope: contractapi.ScopeAgentRead,
			Label: label, Created: now, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return contractapi.TokenID(tok), contractapi.HashToken(tok)
	}
	active := func(hash string, want bool) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			tok, err := apptest.DatabaseOf(g.H.Gateway).AgentTokenByHash(ctx, hash)
			return err == nil && tok.Active(time.Now()) == want
		}
	}
	id, hash := token(a, "first")
	tableOnBoth(t, nodes, "agent_tokens", "the first token did not reach both gateways", active(hash, true))
	_, hx := token(a, "of web-1")
	_, hy := token(b, "of web-2")
	tableOnBoth(t, nodes, "agent_tokens", "two tokens made at the same moment are not both on both gateways", func(g *group_of_gateways.GroupNode) bool {
		return active(hx, true)(g) && active(hy, true)(g)
	})
	if err := apptest.DatabaseOf(b.H.Gateway).RevokeAgentToken(ctx, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	tableOnBoth(t, nodes, "agent_tokens", "a token revoked on one gateway is not revoked on both", active(hash, false))
	sameTable(t, nodes, "agent_tokens", "at the end")
	if !active(hx, true)(a) || !active(hy, true)(a) {
		t.Error("the revocation of one token took another one with it")
	}

	// Released senders, as "Freigeben" stores them: the row, and the
	// exception in the gate of the gateway it was made on.
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	release := func(g *group_of_gateways.GroupNode, ip string) {
		t.Helper()
		if err := apptest.DatabaseOf(g.H.Gateway).AddException(ctx, store.Exception{IP: ip, Sources: []decisions.Source{decisions.Dashboard}, Expires: until}); err != nil {
			t.Fatal(err)
		}
		apptest.ReleasedClientsOf(g.H.Gateway).Add(netip.MustParseAddr(ip), []decisions.Source{decisions.Dashboard}, until)
	}
	released := func(ips ...string) func(g *group_of_gateways.GroupNode) bool {
		return func(g *group_of_gateways.GroupNode) bool {
			for _, ip := range ips {
				if !apptest.ReleasedClientsOf(g.H.Gateway).Has(netip.MustParseAddr(ip), decisions.Dashboard, time.Now()) {
					return false
				}
			}
			return true
		}
	}
	release(a, "203.0.113.70")
	tableOnBoth(t, nodes, "ip_exceptions", "the first released sender is not released on both gateways", released("203.0.113.70"))
	release(a, "203.0.113.71")
	release(b, "203.0.113.72")
	tableOnBoth(t, nodes, "ip_exceptions", "two senders released at the same moment are not both released on both gateways", released("203.0.113.70", "203.0.113.71", "203.0.113.72"))
	sameTable(t, nodes, "ip_exceptions", "at the end")
}
