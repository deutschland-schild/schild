package export_record

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

func TestApplyIPMode(t *testing.T) {
	cases := []struct {
		raw, mode, want string
	}{
		{"203.0.113.42", config.ExportIPTruncated, "203.0.113.0/24"},
		{"2001:db8:1:2:3::4", config.ExportIPTruncated, "2001:db8:1::/48"},
		{"::ffff:203.0.113.42", config.ExportIPTruncated, "203.0.113.0/24"},
		{"203.0.113.42", config.ExportIPFull, "203.0.113.42"},
		{"203.0.113.42", config.ExportIPNone, ""},
		{"", config.ExportIPFull, ""},
	}
	for _, tc := range cases {
		if got := applyIPModeToText(tc.raw, tc.mode); got != tc.want {
			t.Errorf("applyIPModeToText(%q, %q) = %q, want %q", tc.raw, tc.mode, got, tc.want)
		}
	}
}

func TestNewFromRequestRedactsPathAndNormalizesHost(t *testing.T) {
	jwt := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "testonlysig123"}, ".")
	token := strings.Repeat("9f8e7d6c", 5)
	e := monitoring.ServedRequest{
		Time:    time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
		Site:    "shop",
		Host:    "  Shop.Example.COM. ",
		RawPath: "/users/alice@example.com/reset/" + token + "/jwt/" + jwt + "/orders/12345",
		UA:      strings.Repeat("x", 1500),
		Method:  "GET",
		Status:  200,
		Client:  netip.MustParseAddr("203.0.113.42"),
	}
	rec := NewFromRequest("gw-1", config.ExportIPTruncated, e)
	if rec.Host != "shop.example.com" {
		t.Errorf("Host = %q, want %q", rec.Host, "shop.example.com")
	}
	for _, secret := range []string{"alice@example.com", token, jwt} {
		if strings.Contains(rec.Path, secret) {
			t.Errorf("Path leaked secret %q: %q", secret, rec.Path)
		}
		if strings.Contains(rec.Summary, secret) {
			t.Errorf("Summary leaked secret %q: %q", secret, rec.Summary)
		}
	}
	if !strings.Contains(rec.Path, "/orders/12345") {
		t.Errorf("Path lost normal segments: %q", rec.Path)
	}
	if len(rec.UA) != 1024 {
		t.Errorf("len(UA) = %d, want 1024", len(rec.UA))
	}
}
