package integration

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Ids of a portal key and of an agent token: public ids, no secrets.
var (
	portalID = "pk_" + strings.Repeat("0123", 3)
	tokenID  = "tok_" + strings.Repeat("0123", 3)
)

func claims() Claims {
	return Claims{Key: portalID, ID: "00112233445566aa", Website: "shop.example", Capabilities: []string{CapEventsRead, CapTrafficRead},
		Actor: "u-1", Addresses: AddressesNetwork, Issued: 1796030000, Expires: 1796030900}
}

// A session token is valid with the signing key of its portal key only, and
// no part of it can be changed.
func TestSessionToken(t *testing.T) {
	key, other := NewSignKey(), NewSignKey()
	tok, err := SignSession(key, claims())
	if err != nil || !strings.HasPrefix(tok, SessionPrefix) || len(tok) > MaxSessionToken {
		t.Fatalf("token %q: %v", tok, err)
	}
	got, err := VerifySession(key, tok)
	if err != nil || got.Website != "shop.example" || got.ID != "00112233445566aa" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	if _, err := VerifySession(other, tok); err == nil {
		t.Error("a token verifies with the signing key of another portal key")
	}
	if _, err := SignSession(key[:16], claims()); err == nil {
		t.Error("a short signing key signs")
	}
	body, sig, _ := strings.Cut(strings.TrimPrefix(tok, SessionPrefix), ".")
	forge := func(f func(c *Claims)) string {
		c := claims()
		f(&c)
		raw, _ := json.Marshal(c)
		return SessionPrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + sig
	}
	raw, _ := base64.RawURLEncoding.DecodeString(body)
	for name, bad := range map[string]string{
		"another website":      forge(func(c *Claims) { c.Website = "other.example" }),
		"one more capability":  forge(func(c *Claims) { c.Capabilities = []string{CapEventsRead, CapExceptionsWrite, CapTrafficRead} }),
		"full addresses":       forge(func(c *Claims) { c.Addresses = AddressesFull }),
		"a later end":          forge(func(c *Claims) { c.Expires += 600 }),
		"another actor":        forge(func(c *Claims) { c.Actor = "u-2" }),
		"no signature":         SessionPrefix + body + ".",
		"no separator":         SessionPrefix + body,
		"another prefix":       "sat1_" + body + "." + sig,
		"spaces in the claims": SessionPrefix + base64.RawURLEncoding.EncodeToString(append([]byte(" "), raw...)) + "." + sig,
		"too long":             tok + strings.Repeat("A", MaxSessionToken),
		"empty":                "",
	} {
		if _, err := VerifySession(key, bad); err == nil {
			t.Errorf("a token with %s verifies", name)
		}
	}
	// Claims a gateway would never sign are refused even with a valid MAC.
	for name, f := range map[string]func(c *Claims){
		"a lifetime above the ceiling": func(c *Claims) { c.Expires = c.Issued + MaxTTL + 1 },
		"an unknown capability":        func(c *Claims) { c.Capabilities = []string{"blocks:write"} },
		"unsorted capabilities":        func(c *Claims) { c.Capabilities = []string{CapTrafficRead, CapEventsRead} },
		"no website":                   func(c *Claims) { c.Website = "" },
		"a key id of another shape":    func(c *Claims) { c.Key = tokenID },
	} {
		c := claims()
		f(&c)
		tok, _ := SignSession(key, c)
		if _, err := VerifySession(key, tok); err == nil {
			t.Errorf("a signed token with %s verifies", name)
		}
	}
}

func TestPortalKey(t *testing.T) {
	k := NewKey()
	if !ValidKey(k) || ValidKey(k[:len(k)-1]) || ValidKey("sat1_"+k[5:]) || !ValidKeyID(KeyID(k)) || NewKey() == k {
		t.Fatalf("key %q, id %q", k, KeyID(k))
	}
	if strings.Contains(HashKey(k), k[5:]) || len(HashKey(k)) != 64 {
		t.Error("the stored form holds the key")
	}
	for _, bad := range []string{"0d", "366d", "30", "d", "-1d", "1.5d"} {
		if _, err := ParseKeyTTL(bad); err == nil {
			t.Errorf("expiry %q accepted", bad)
		}
	}
}

// No capability is given without being named, and one this build does not
// serve cannot be named.
func TestCapabilities(t *testing.T) {
	if _, err := CheckCapabilities(nil); err == nil {
		t.Error("an empty list is accepted")
	}
	for _, c := range Planned {
		if ValidCapability(c) {
			t.Errorf("%s is planned and served", c)
		}
		if _, err := CheckCapabilities([]string{c}); err == nil {
			t.Errorf("%s can be named", c)
		}
	}
	if _, err := CheckCapabilities([]string{CapTrafficRead, CapTrafficRead}); err == nil {
		t.Error("a capability named twice is accepted")
	}
	for _, c := range Capabilities {
		if CapabilityHelp[c] == "" {
			t.Errorf("%s has no help text", c)
		}
	}
	for _, a := range []string{"anna@shop.example", "Anna Muster", "", strings.Repeat("a", 65)} {
		if ValidActor(a) {
			t.Errorf("actor %q accepted", a)
		}
	}
}
