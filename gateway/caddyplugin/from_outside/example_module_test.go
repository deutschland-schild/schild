package from_outside

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestExampleModuleOfAThirdParty: the example compiles in a build outside of this repository, a
// gateway loads it with its setting from the Caddyfile, and it counts. A reload keeps the count.
func TestExampleModuleOfAThirdParty(t *testing.T) {
	const example = "example.com/slow_requests"
	folder, err := filepath.Abs("../../examples/slow_requests")
	if err != nil {
		t.Fatal(err)
	}
	outside := newOutsideModule(t,
		map[string][]string{"gateway": append(caddymodulesOf("storage", "hot_path", "metrics"), example)},
		map[string]string{example: folder})
	outside.run(t, "vet", example)

	const slow = 150 * time.Millisecond
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(slow)
		}
	}))
	t.Cleanup(backend.Close)
	website, numbers := testport.Free(t), testport.Free(t)
	var dataDir string
	settings := func(over time.Duration) string {
		return caddyfile(dataDir, fmt.Sprintf("metrics {\n\t\t\tlisten %s\n\t\t}\n\t\tslow_requests {\n\t\t\tover %s\n\t\t}", numbers, over), website, backend.URL)
	}
	caddy := newOwnCaddy(t, outside.build(t, "gateway"), func(dir string) string {
		dataDir = dir
		return settings(slow / 2)
	})
	if got := caddy.output(t, "list-modules"); !strings.Contains(got, "schild.slow_requests\n") {
		t.Errorf("the program does not have the module:\n%s", got)
	}
	caddy.start(t, "http://"+website)

	count := func() (n int) {
		t.Helper()
		_, body, err := visit(t, "http://"+numbers+"/metrics")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(body) {
			if number, ok := strings.CutPrefix(line, `slow_requests_total{website="shop"} `); ok {
				if n, err = strconv.Atoi(strings.TrimSpace(number)); err != nil {
					t.Fatal(err)
				}
			}
		}
		return n
	}
	visitSlowPage := func() {
		t.Helper()
		if status, _, err := visit(t, "http://"+website+"/slow"); err != nil || status != http.StatusOK {
			t.Fatalf("the website answers %d, %v", status, err)
		}
	}
	reload := func(over time.Duration) {
		t.Helper()
		caddy.writeCaddyfile(t, settings(over))
		caddy.output(t, caddy.withConfig("reload")...)
	}
	// The module counts after the visitor has the answer.
	visitAndWaitForMoreThan := func(before int) (after int) {
		t.Helper()
		visitSlowPage()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if after = count(); after > before {
				return after
			}
		}
		t.Fatalf("the metrics say %d slow requests after one more, and %d before", after, before)
		return 0
	}

	first := visitAndWaitForMoreThan(count())
	reload(slow / 3)
	if got := count(); got < first {
		t.Errorf("%d slow requests after a reload, %d before", got, first)
	}
	second := visitAndWaitForMoreThan(first)
	reload(time.Hour)
	visitSlowPage()
	if got := count(); got != second {
		t.Errorf("a request below the new limit was counted: %d, want %d", got, second)
	}
}
