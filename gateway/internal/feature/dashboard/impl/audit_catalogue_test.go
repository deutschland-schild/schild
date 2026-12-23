//go:build !release

package impl_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	contract "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// FEAT-16 (contracts/audit.md section 2): the list of actions is compared
// with the routes the dashboard registers, not with the API document alone.
// Every route with POST, PUT, PATCH or DELETE names its operation with
// s.asOperation, and every such operation is in an action or in not_audited with
// its reason; every dashboard operation of the catalogue is a route.
func TestEveryWritingRouteIsInTheAuditCatalogue(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files", err)
	}
	route := regexp.MustCompile(`(?:\ba|\bwithSession|mux\.HandleFunc|mux\.Handle)\("(POST|PUT|PATCH|DELETE) "\+apiPrefix\+"([^"]*)",\s*(.*)\)\s*$`)
	named := regexp.MustCompile(`^s\.asOperation\("([A-Za-z]+)", s\.[A-Za-z]+\)$`)
	routes := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			m := route.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			op := named.FindStringSubmatch(m[3])
			if op == nil {
				t.Errorf("%s: %s %s is registered without s.asOperation: a writing route names its operation", f, m[1], m[2])
				continue
			}
			routes["dashboard:"+op[1]] = m[1] + " " + m[2]
		}
	}
	// The routes the modules bring are no text of this package.
	fromModules := 0
	var ofModules []contract.Endpoint
	for _, m := range apptest.New(t, apptest.Options{}).Gateway.RunningModules() {
		if m, ok := m.(contract.ProvidesDashboardEndpoints); ok {
			ofModules = append(ofModules, m.DashboardEndpoints()...)
		}
	}
	for _, r := range ofModules {
		if r.Method == "GET" {
			continue
		}
		if r.Operation == "" {
			t.Errorf("%s %s of a module names no operation", r.Method, r.Path)
			continue
		}
		routes["dashboard:"+r.Operation] = r.Method + " " + r.Path
		fromModules++
	}
	if len(routes) < 40 || fromModules == 0 {
		t.Fatalf("found %d writing routes, %d of modules: the scan misses most of them", len(routes), fromModules)
	}
	listed := map[string]bool{}
	for _, a := range audit.Actions.Actions {
		for _, op := range a.Operations {
			if strings.HasPrefix(op, "dashboard:") {
				listed[op] = true
			}
		}
	}
	for _, o := range audit.Actions.NotAudited {
		if strings.HasPrefix(o.Operation, "dashboard:") {
			if listed[o.Operation] {
				t.Errorf("%s is in an action and in not_audited", o.Operation)
			}
			if o.Reason == "" {
				t.Errorf("%s is not audited without a reason", o.Operation)
			}
			listed[o.Operation] = true
		}
	}
	for op, r := range routes {
		if !listed[op] {
			t.Errorf("%s (%s) changes something and is neither in an action nor in not_audited", op, r)
		}
	}
	for op := range listed {
		if _, ok := routes[op]; !ok {
			t.Errorf("the catalogue names %s, which is no writing route of the dashboard", op)
		}
	}
	// The routes the API document does not name are served all the same.
	for _, o := range audit.Actions.Undocumented {
		if r, ok := routes[o.Operation]; !ok || !strings.HasSuffix(o.Route, strings.SplitN(r, " ", 2)[1]) {
			t.Errorf("undocumented %s (%s) is no route: have %q", o.Operation, o.Route, r)
		}
	}
}
