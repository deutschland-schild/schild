package request_inspection

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
)

// manyArgs is a GET query like the re-measurement's (n short arguments of
// harmless text).
func manyArgs(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("f%d=lorem+ipsum+%d", i, i)
	}
	return strings.Join(parts, "&")
}

// The cost classes: ordinary Laravel, WordPress and Livewire requests are
// cheap; the re-measurement's attack shapes are expensive.
func TestEstimateClasses(t *testing.T) {
	l := defaultEvalLimits()
	q := func(s string) Shape { return Shape{QueryArgs: hard_limits.QueryArgs(s), QueryBytes: len(s)} }
	cheap := map[string]Shape{
		"GET /":                          {},
		"GET with a few args":            q("page=2&sort=name&q=schuhe"),
		"Laravel login":                  {Cookies: 3, Body: BodyInfo{Bytes: 120, Args: 4}},
		"Livewire update (8 KiB JSON)":   {Cookies: 4, Body: BodyInfo{Bytes: 8 << 10, Args: 40}},
		"WordPress comment":              {Cookies: 10, Body: BodyInfo{Bytes: 2 << 10, Args: 8}},
		"5 MB multipart upload, 3 parts": {Body: BodyInfo{Bytes: 5 << 20, Args: 3, Files: true}},
		"GET with a 1 KiB path":          {TargetBytes: 1 << 10},
	}
	for name, s := range cheap {
		if c := l.Estimate(s); c.Heavy {
			t.Errorf("%s: expensive (%+v)", name, c)
		}
	}
	heavy := map[string]Shape{
		"GET with 990 args":         q(manyArgs(990)),
		"GET with 100 args":         q(manyArgs(100)),
		"GET with a 6 KiB query":    q("q=" + strings.Repeat("a", 6<<10)),
		"126 KB form, one argument": {Body: BodyInfo{Bytes: 126 << 10, Args: 1}},
		"JSON with 990 keys":        {Body: BodyInfo{Bytes: 123 << 10, Args: 1980}},
		"multipart with 200 parts":  {Body: BodyInfo{Bytes: 40 << 10, Args: 200, Files: true}},
		// Security audit 2026-11-05: CRS reads path and Host like the query.
		"GET with a 6 KiB path": {TargetBytes: 6 << 10},
		"GET with a 6 KiB Host": {TargetBytes: 6 << 10},
	}
	for name, s := range heavy {
		if c := l.Estimate(s); !c.Heavy {
			t.Errorf("%s: cheap (%+v)", name, c)
		}
	}
	// Memory grows with the arguments.
	if a, b := l.Estimate(q(manyArgs(990))).Mem, l.Estimate(q(manyArgs(100))).Mem; a < 9*b/2 || a < 64<<20 {
		t.Errorf("memory estimate: 990 args %d, 100 args %d", a, b)
	}
}

// ADR-0014 re-measurement, finding 4: a text body gets an allowance on top of
// eval_timeout, so a large harmless form is inspected instead of answered
// 503 every time; capped at MaxBudget.
func TestBodyBudget(t *testing.T) {
	l := EvalLimits{BodyAllowance: 4 * time.Millisecond, MaxBudget: 10 * time.Second}.norm()
	base := time.Second
	cases := []struct {
		s    Shape
		want time.Duration
	}{
		{Shape{}, base},
		{Shape{QueryArgs: 990, QueryBytes: 60 << 10}, base},
		{Shape{Body: BodyInfo{Bytes: 388 << 10, Args: 1}}, base + 388*4*time.Millisecond},
		{Shape{Body: BodyInfo{Bytes: 5 << 20, Args: 3, Files: true}}, base},
		{Shape{Body: BodyInfo{Bytes: 13 << 20, Args: 1}}, 10 * time.Second},
	}
	for _, tc := range cases {
		if got := bodyBudget(l, base, tc.s); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.s, got, tc.want)
		}
	}
	if got := bodyBudget(l, 20*time.Second, Shape{Body: BodyInfo{Bytes: 1 << 10}}); got != 20*time.Second {
		t.Errorf("never below eval_timeout: %v", got)
	}
}

// Text fields of a multipart form are expensive like any text, file parts are
// not, and the text gets the budget of a text body.
func TestMultipartTextIsHeavy(t *testing.T) {
	l := defaultEvalLimits()
	text := Shape{Body: BodyInfo{Bytes: 400 << 10, Args: 1, Files: true, Text: 400 << 10}}
	file := Shape{Body: BodyInfo{Bytes: 400 << 10, Args: 1, Files: true}}
	if !l.Estimate(text).Heavy || l.Estimate(file).Heavy {
		t.Fatalf("text heavy %v, file heavy %v", l.Estimate(text).Heavy, l.Estimate(file).Heavy)
	}
	if bodyBudget(l, time.Second, text) <= time.Second || bodyBudget(l, time.Second, file) != time.Second {
		t.Fatal("budget")
	}
}
