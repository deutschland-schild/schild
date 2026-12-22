package host_commands_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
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

func TestCallAndClose(t *testing.T) {
	dir := shortDir(t)
	if _, err := host_commands.Call(context.Background(), dir, host_commands.Request{Op: host_commands.OpResetDashboard}); !errors.Is(err, host_commands.ErrUnavailable) {
		t.Fatalf("without server: %v", err)
	}
	s := controltest.Serve(t, dir, func(_ context.Context, r host_commands.Request) host_commands.Response {
		if r.Op != host_commands.OpResetDashboard {
			return host_commands.Response{Error: "unknown operation"}
		}
		return host_commands.Response{OK: true, SetupCode: "ABCD-EFGH-JKLM", UsersRemoved: 1, SessionsEnded: 2}
	})
	resp, err := host_commands.Call(context.Background(), dir, host_commands.Request{Op: host_commands.OpResetDashboard, HostUser: "deploy"})
	if err != nil || !resp.OK || resp.SetupCode != "ABCD-EFGH-JKLM" || resp.SessionsEnded != 2 {
		t.Fatalf("%+v %v", resp, err)
	}
	if resp, _ := host_commands.Call(context.Background(), dir, host_commands.Request{Op: "other"}); resp.OK {
		t.Fatal("unknown op answered OK")
	}
	s.Close()
	if _, err := host_commands.Call(context.Background(), dir, host_commands.Request{Op: host_commands.OpResetDashboard}); !errors.Is(err, host_commands.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

// TestLargeAccessRoundTrip: an access lock with every list at its contract
// maximum (32 paths and 16 exceptions of 255 bytes, 64 addresses) fits into
// a request, and the protections of many websites into an answer.
func TestLargeAccessRoundTrip(t *testing.T) {
	dir := shortDir(t)
	controltest.Serve(t, dir, func(_ context.Context, r host_commands.Request) host_commands.Response {
		if r.Access == nil {
			return host_commands.Response{Error: "no access"}
		}
		var out []host_commands.AccessInfo
		for i := range 100 {
			out = append(out, host_commands.AccessInfo{Website: fmt.Sprintf("site-%d.example", i), Scope: r.Access.Scope, Paths: r.Access.Paths,
				Except: r.Access.Except, Addresses: r.Access.Addresses, Password: true})
		}
		return host_commands.Response{OK: true, Access: out}
	})
	long := "/" + strings.Repeat("a", 250)
	set := &host_commands.AccessSet{Scope: "paths", Message: strings.Repeat("m", 500), Password: strings.Repeat("p", 128)}
	for i := range 32 {
		set.Paths = append(set.Paths, fmt.Sprintf("%s%04d", long, i))
	}
	for i := range 16 {
		set.Except = append(set.Except, fmt.Sprintf("%s%04d", long, i))
	}
	for i := range 64 {
		set.Addresses = append(set.Addresses, fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128", i))
	}
	resp, err := host_commands.Call(context.Background(), dir, host_commands.Request{Op: host_commands.OpAccessSet, Website: "shop.example", Access: set})
	if err != nil || !resp.OK || len(resp.Access) != 100 || len(resp.Access[99].Paths) != 32 || resp.Access[99].Paths[31] != set.Paths[31] {
		t.Fatalf("large access_set: ok=%v %q err=%v", resp.OK, resp.Error, err)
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
		_, err = host_commands.Call(t.Context(), dir, host_commands.Request{Op: host_commands.OpSetupCode})
		_ = srv.Close()
		if err == nil || errors.Is(err, host_commands.ErrUnavailable) != unavailable {
			t.Errorf("%d: %v, unavailable want %v", status, err, unavailable)
		}
	}
}
