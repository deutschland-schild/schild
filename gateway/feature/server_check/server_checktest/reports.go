//go:build !release

package server_checktest

import (
	"context"
	"log/slog"
	"testing"
	"time"

	hc "github.com/deutschland-schild/schild/contract/hostcheck"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_agent"
	"github.com/deutschland-schild/schild/gateway/feature/server_check/internal/host_check"
)

// recordedServers has a folder for each server whose answers were recorded, such as debian12. The
// path is relative to the folder of a test in feature/<name>/<package>.
const recordedServers = "../../server_check/internal/host_check/testdata/hosts/"

// WriteLocalReport checks a recorded server as `schild check` does at that time, and writes the
// report into dir. change, when set, changes it before.
func WriteLocalReport(t testing.TB, dir, server string, at time.Time, change func(*hc.Report)) {
	t.Helper()
	r := host_check.Run(t.Context(), &host_check.FixtureEnv{Dir: recordedServers + server, Time: at}, host_check.Options{Role: hc.RoleGateway})
	if change != nil {
		change(r)
	}
	b, err := host_check.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host_check.WriteReport(dir, r, b, 30); err != nil {
		t.Fatal(err)
	}
}

// EnrolOptions say with which gateway an agent enrols.
type EnrolOptions = host_agent.EnrolOptions

// Enrol enrols an agent as `schild-agent enrol` does.
func Enrol(ctx context.Context, o EnrolOptions) (*host_agent.State, error) {
	return host_agent.Enrol(ctx, o)
}

// AgentOf is the enrolled agent of dir, which checks a recorded server.
func AgentOf(t testing.TB, dir, server string, at time.Time) *host_agent.Agent {
	t.Helper()
	a, err := host_agent.New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a.Env = &host_check.FixtureEnv{Dir: recordedServers + server, Time: at}
	return a
}
