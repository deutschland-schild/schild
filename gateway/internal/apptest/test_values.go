//go:build !release

package apptest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	NoBehaviour = "schild.behaviour"
	// dashboardLimitsKey has the rate limits of the dashboard in schild.db.
	DashboardLimitsKey = "behaviour_rate_limits_v1"
)

const AgentListen = "127.0.0.1:8789"

// SameJSON compares two values by what they say. Numbers keep every digit.
func SameJSON(a, b string) bool {
	parse := func(s string) (string, bool) {
		var x any
		d := json.NewDecoder(strings.NewReader(s))
		d.UseNumber()
		if d.Decode(&x) != nil || d.More() {
			return "", false
		}
		out, err := json.Marshal(x)
		return string(out), err == nil
	}
	x, okx := parse(a)
	y, oky := parse(b)
	if !okx || !oky {
		return a == b
	}
	return x == y
}

// Last5m is a range the ten second ring answers: a range of hours is read
// from rings whose step may still be open.
func Last5m() string {
	now := time.Now().UTC()
	return "from=" + now.Add(-5*time.Minute).Format(time.RFC3339) + "&to=" + now.Add(time.Minute).Format(time.RFC3339)
}

func SiteFile(t *testing.T, h *Harness) (path, text string) {
	t.Helper()
	path = filepath.Join(h.Dir, "schild.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, string(b)
}

func GrepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
