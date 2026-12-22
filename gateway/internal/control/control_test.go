package control_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/control"
	"github.com/deutschland-schild/schild/gateway/internal/control/controltest"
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
	release, err := control.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.Lock(dir); !errors.Is(err, control.ErrLocked) {
		t.Fatalf("second lock: %v, want ErrLocked", err)
	}
	release()
	r2, err := control.Lock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	r2()
}

func TestCallAndClose(t *testing.T) {
	dir := shortDir(t)
	if _, err := control.Call(context.Background(), dir, control.Request{Op: control.OpResetDashboard}); !errors.Is(err, control.ErrUnavailable) {
		t.Fatalf("without server: %v", err)
	}
	s := controltest.Serve(t, dir, func(_ context.Context, r control.Request) control.Response {
		if r.Op != control.OpResetDashboard {
			return control.Response{Error: "unknown operation"}
		}
		return control.Response{OK: true, SetupCode: "ABCD-EFGH-JKLM", UsersRemoved: 1, SessionsEnded: 2}
	})
	resp, err := control.Call(context.Background(), dir, control.Request{Op: control.OpResetDashboard, HostUser: "deploy"})
	if err != nil || !resp.OK || resp.SetupCode != "ABCD-EFGH-JKLM" || resp.SessionsEnded != 2 {
		t.Fatalf("%+v %v", resp, err)
	}
	if resp, _ := control.Call(context.Background(), dir, control.Request{Op: "other"}); resp.OK {
		t.Fatal("unknown op answered OK")
	}
	s.Close()
	if _, err := control.Call(context.Background(), dir, control.Request{Op: control.OpResetDashboard}); !errors.Is(err, control.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

// TestLargeAccessRoundTrip: an access lock with every list at its contract
// maximum (32 paths and 16 exceptions of 255 bytes, 64 addresses) fits into
// a request, and the protections of many websites into an answer.
func TestLargeAccessRoundTrip(t *testing.T) {
	dir := shortDir(t)
	controltest.Serve(t, dir, func(_ context.Context, r control.Request) control.Response {
		if r.Access == nil {
			return control.Response{Error: "no access"}
		}
		var out []control.AccessInfo
		for i := range 100 {
			out = append(out, control.AccessInfo{Website: fmt.Sprintf("site-%d.example", i), Scope: r.Access.Scope, Paths: r.Access.Paths,
				Except: r.Access.Except, Addresses: r.Access.Addresses, Password: true})
		}
		return control.Response{OK: true, Access: out}
	})
	long := "/" + strings.Repeat("a", 250)
	set := &control.AccessSet{Scope: "paths", Message: strings.Repeat("m", 500), Password: strings.Repeat("p", 128)}
	for i := range 32 {
		set.Paths = append(set.Paths, fmt.Sprintf("%s%04d", long, i))
	}
	for i := range 16 {
		set.Except = append(set.Except, fmt.Sprintf("%s%04d", long, i))
	}
	for i := range 64 {
		set.Addresses = append(set.Addresses, fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128", i))
	}
	resp, err := control.Call(context.Background(), dir, control.Request{Op: control.OpAccessSet, Website: "shop.example", Access: set})
	if err != nil || !resp.OK || len(resp.Access) != 100 || len(resp.Access[99].Paths) != 32 || resp.Access[99].Paths[31] != set.Paths[31] {
		t.Fatalf("large access_set: ok=%v %q err=%v", resp.OK, resp.Error, err)
	}
}

// TestCallErrors: a gateway that starts or stops is unavailable, any other
// refusal of the admin API is an error of its own.
func TestCallErrors(t *testing.T) {
	for status, unavailable := range map[int]bool{http.StatusServiceUnavailable: true, http.StatusNotFound: false} {
		dir := shortDir(t)
		ln, err := net.Listen("unix", control.SocketPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })}
		go func() { _ = srv.Serve(ln) }()
		_, err = control.Call(t.Context(), dir, control.Request{Op: control.OpSetupCode})
		_ = srv.Close()
		if err == nil || errors.Is(err, control.ErrUnavailable) != unavailable {
			t.Errorf("%d: %v, unavailable want %v", status, err, unavailable)
		}
	}
}
