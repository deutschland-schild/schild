package host_commands_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands/controltest"
)

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestLockExclusive(t *testing.T) {
	dir := shortDir(t)
	release, err := host_commands.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host_commands.Lock(dir); !errors.Is(err, host_commands.ErrLocked) {
		t.Fatalf("second lock: %v, want ErrLocked", err)
	}
	release()
	r2, err := host_commands.Lock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	r2()
}

type (
	resetRequest struct {
		Note string `json:"note"`
	}
	resetAnswer struct {
		SetupCode string `json:"setup_code"`
		Note      string `json:"note"`
	}
)

var (
	reset = host_commands.Operation[resetRequest, resetAnswer]{Op: "reset", Audit: "dashboard reset"}
	other = host_commands.Operation[resetRequest, resetAnswer]{Op: "other"}
)

// serve answers the given commands as the core does, and returns the server.
func serve(t *testing.T, dir string, commands ...host_commands.Command) *httptest.Server {
	return controltest.Serve(t, dir, func(ctx context.Context, r host_commands.Request) host_commands.Response {
		for _, c := range commands {
			if c.Op == r.Op {
				return c.Handler(host_commands.WithCaller(ctx, host_commands.Caller{Operation: c.Audit, HostUser: r.HostUser}), r)
			}
		}
		return host_commands.Response{Error: "unknown operation"}
	})
}

// TestCallAndClose: the messages of a feature arrive as they were sent, with the account of the
// host, and a refusal with its reason.
func TestCallAndClose(t *testing.T) {
	t.Setenv("SUDO_USER", "deploy")
	dir := shortDir(t)
	if _, err := reset.Call(t.Context(), dir, resetRequest{}); !errors.Is(err, host_commands.ErrUnavailable) {
		t.Fatalf("without server: %v", err)
	}
	s := serve(t, dir, reset.AnsweredBy(func(ctx context.Context, req resetRequest) (resetAnswer, error) {
		if req.Note == "no" {
			return resetAnswer{}, errors.New("not today")
		}
		if caller, _ := host_commands.CallerOf(ctx); caller != (host_commands.Caller{Operation: "dashboard reset", HostUser: "deploy"}) {
			t.Errorf("the caller is %+v", caller)
		}
		return resetAnswer{SetupCode: "ABCD-EFGH-JKLM", Note: req.Note}, nil
	}))
	if answer, err := reset.Call(t.Context(), dir, resetRequest{Note: "hello"}); err != nil || answer != (resetAnswer{SetupCode: "ABCD-EFGH-JKLM", Note: "hello"}) {
		t.Fatalf("%+v %v", answer, err)
	}
	if _, err := reset.Call(t.Context(), dir, resetRequest{Note: "no"}); !errors.Is(err, host_commands.ErrRefused) || err.Error() != "not today" {
		t.Fatalf("a refusal: %v", err)
	}
	if _, err := other.Call(t.Context(), dir, resetRequest{}); !errors.Is(err, host_commands.ErrRefused) || err.Error() != "unknown operation" {
		t.Fatalf("unknown op: %v", err)
	}
	s.Close()
	if _, err := reset.Call(t.Context(), dir, resetRequest{}); !errors.Is(err, host_commands.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

// TestOtherVersion: after an update the command is newer than the gateway until that restarts.
// Neither side takes a message without a body for an empty one.
func TestOtherVersion(t *testing.T) {
	asked := false
	command := reset.AnsweredBy(func(context.Context, resetRequest) (resetAnswer, error) { asked = true; return resetAnswer{}, nil })
	if resp := command.Handler(t.Context(), host_commands.Request{Op: "reset"}); resp.OK || asked || !strings.Contains(resp.Error, "restart schild") {
		t.Errorf("a request without a body: %+v, asked %v", resp, asked)
	}
	dir := shortDir(t)
	controltest.Serve(t, dir, func(context.Context, host_commands.Request) host_commands.Response {
		return host_commands.Response{OK: true}
	})
	if _, err := reset.Call(t.Context(), dir, resetRequest{}); err == nil || errors.Is(err, host_commands.ErrRefused) || !strings.Contains(err.Error(), "restart schild") {
		t.Errorf("an answer without a body: %v", err)
	}
}

// TestLargeMessages: an access lock with every list at its contract maximum (32 paths and 16
// exceptions of 255 bytes, 64 addresses) fits into a request, and the protections of many
// websites into an answer.
func TestLargeMessages(t *testing.T) {
	echo := host_commands.Operation[[]string, [][]string]{Op: "echo"}
	dir := shortDir(t)
	serve(t, dir, echo.AnsweredBy(func(_ context.Context, lists []string) ([][]string, error) {
		return slices.Repeat([][]string{lists}, 100), nil
	}))
	lists := []string{strings.Repeat("m", 500), strings.Repeat("p", 128)}
	lists = append(lists, slices.Repeat([]string{"/" + strings.Repeat("a", 254)}, 32+16)...)
	lists = append(lists, slices.Repeat([]string{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"}, 64)...)
	answer, err := echo.Call(t.Context(), dir, lists)
	if err != nil || len(answer) != 100 || !slices.Equal(answer[99], lists) {
		t.Fatalf("%d lists, %v", len(answer), err)
	}
}

// TestCallErrors: a gateway that starts or stops is unavailable, any other
// refusal of the admin API is an error of its own.
func TestCallErrors(t *testing.T) {
	for status, unavailable := range map[int]bool{http.StatusServiceUnavailable: true, http.StatusNotFound: false} {
		dir := shortDir(t)
		ln, err := net.Listen("unix", host_commands.SocketPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })}
		go func() { _ = srv.Serve(ln) }()
		_, err = reset.Call(t.Context(), dir, resetRequest{})
		_ = srv.Close()
		if err == nil || errors.Is(err, host_commands.ErrUnavailable) != unavailable {
			t.Errorf("%d: %v, unavailable want %v", status, err, unavailable)
		}
	}
}
