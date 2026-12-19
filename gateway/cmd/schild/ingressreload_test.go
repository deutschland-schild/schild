//go:build !release

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/control"
)

// waitIngressReady waits until the ingress of the start runs; a reload or
// load is refused until then, which can happen right after apptest.New returns
// on a busy CI machine.
func waitIngressReady(h *apptest.Harness) {
	h.WaitFor("the ingress of the start runs", func() bool {
		_, err := h.App.ReloadIngress(false)
		return err == nil
	})
}

// The host command reloads the Caddyfile of the running gateway (FEAT-01), and
// says why when the gateway refuses.
func TestIngressReloadRunningGateway(t *testing.T) {
	const site = "{\n\tauto_https off\n}\nhttp://shop.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
	h := apptest.New(t, apptest.Options{Dir: shortDir(t), Listeners: true, Caddyfile: site})
	data := filepath.Dir(h.App.Store.Path())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	if err := reloadIngress(ctx, data, "deploy", false, &out); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("without a control path: %v", err)
	}
	srv, err := h.App.ServeControl(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	waitIngressReady(h)
	if err := reloadIngress(ctx, data, "deploy", false, &out); err != nil || !strings.Contains(out.String(), "Caddyfile unchanged: 1 websites") {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	f := filepath.Join(h.Dir, "Caddyfile")
	text, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	neu := strings.ReplaceAll(string(text), "shop.example", "neu.example")
	if err := os.WriteFile(f, []byte(string(text)+neu[strings.Index(neu, "http://"):]), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadIngress(ctx, data, "deploy", false, &out); err != nil || !strings.Contains(out.String(), "Caddyfile reloaded: 2 websites") {
		t.Fatalf("%v %s", err, out.String())
	}
	if err := os.WriteFile(f, []byte(strings.ReplaceAll(string(text), "\tschild\n", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadIngress(ctx, data, "deploy", false, &out); err == nil || !strings.Contains(err.Error(), "the running Caddyfile stays") || !strings.Contains(err.Error(), "without schild") {
		t.Fatalf("refused: %v", err)
	}
}

// The host command sends a Caddyfile to the running gateway, which loads it
// and keeps it in its data directory; the file of schild.yaml stays.
func TestIngressLoadRunningGateway(t *testing.T) {
	const site = "{\n\tauto_https off\n}\nhttp://shop.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
	h := apptest.New(t, apptest.Options{Dir: shortDir(t), Listeners: true, Caddyfile: site})
	data := filepath.Dir(h.App.Store.Path())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := filepath.Join(h.Dir, "Caddyfile")
	text, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	neu := strings.ReplaceAll(string(text), "shop.example", "neu.example")
	two := string(text) + neu[strings.Index(neu, "http://"):]
	var out bytes.Buffer
	if err := loadIngress(ctx, data, strings.NewReader(two), control.Request{}, false, &out); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("without a control path: %v", err)
	}
	srv, err := h.App.ServeControl(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	waitIngressReady(h)
	if err := loadIngress(ctx, data, strings.NewReader(two), control.Request{}, false, &out); err != nil || !strings.Contains(out.String(), "Caddyfile loaded and kept in the data directory: 2 websites") {
		t.Fatalf("%v %s", err, out.String())
	}
	if now, _ := os.ReadFile(app.SentCaddyfilePath(data)); string(now) != two {
		t.Fatalf("the data directory holds %q", now)
	}
	if now, _ := os.ReadFile(f); string(now) != string(text) {
		t.Fatalf("schild wrote the file of schild.yaml: %q", now)
	}
	bad := strings.ReplaceAll(two, "\tschild\n", "")
	if err := loadIngress(ctx, data, strings.NewReader(bad), control.Request{}, false, &out); err == nil || !strings.Contains(err.Error(), "the running Caddyfile stays") || !strings.Contains(err.Error(), "without schild") {
		t.Fatalf("refused: %v", err)
	}
	if now, _ := os.ReadFile(app.SentCaddyfilePath(data)); string(now) != two {
		t.Fatalf("a refused Caddyfile changed the kept one: %q", now)
	}
	if err := loadIngress(ctx, data, strings.NewReader(strings.Repeat("#", 8<<20+1)), control.Request{}, false, &out); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("too large: %v", err)
	}
}

// -json: one object per call, with a code for a program to act on.
func TestIngressLoadJSON(t *testing.T) {
	const site = "{\n\tauto_https off\n}\nhttp://shop.example:{port} {\n\tschild\n\treverse_proxy {backend}\n}\n"
	h := apptest.New(t, apptest.Options{Dir: shortDir(t), Listeners: true, Caddyfile: site})
	data := filepath.Dir(h.App.Store.Path())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := filepath.Join(h.Dir, "Caddyfile")
	text, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	neu := strings.ReplaceAll(string(text), "shop.example", "neu.example")
	two := string(text) + neu[strings.Index(neu, "http://"):]
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	call := func(in string, req control.Request) (ingressAnswer, error) {
		t.Helper()
		var out bytes.Buffer
		err := loadIngress(ctx, data, strings.NewReader(in), req, true, &out)
		var a ingressAnswer
		if strings.Count(out.String(), "\n") != 1 || json.Unmarshal(out.Bytes(), &a) != nil || a.Warnings == nil {
			t.Fatalf("not one JSON object with a list of warnings: %q", out.String())
		}
		return a, err
	}
	if a, err := call(two, control.Request{}); err == nil || a.Result != "failed" || a.Error == nil || a.Error.Code != "unavailable" {
		t.Fatalf("without a control path: %+v %v", a, err)
	}
	srv, err := h.App.ServeControl(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	waitIngressReady(h)
	if a, err := call(two, control.Request{Check: true}); err != nil || a.Result != "accepted" || a.Websites != 2 || a.SHA256 != sum(string(text)) {
		t.Fatalf("check: %+v %v", a, err)
	}
	if _, err := os.Stat(app.SentCaddyfilePath(data)); err == nil {
		t.Fatal("a check kept the Caddyfile")
	}
	if a, err := call(two, control.Request{}); err != nil || a.Result != "loaded" || a.Websites != 2 || a.SHA256 != sum(two) || a.Error != nil {
		t.Fatalf("load: %+v %v", a, err)
	}
	if a, err := call(two, control.Request{}); err != nil || a.Result != "unchanged" || a.SHA256 != sum(two) {
		t.Fatalf("again: %+v %v", a, err)
	}
	for code, bad := range map[string]string{
		"check_refused":     strings.ReplaceAll(two, "\tschild\n", ""),
		"invalid_caddyfile": "{\n",
		"needs_restart":     two + "http://other.example:1 {\n\tschild\n\treverse_proxy 127.0.0.1:9\n}\n",
	} {
		for _, check := range []bool{false, true} {
			a, err := call(bad, control.Request{Check: check})
			if err == nil || a.Result != "refused" || a.Error == nil || a.Error.Code != code || a.Error.Message == "" || a.SHA256 != sum(two) {
				t.Fatalf("%s (check %v): %+v %v", code, check, a, err)
			}
		}
	}
	if a, err := call(strings.Repeat("#", 8<<20+1), control.Request{}); err == nil || a.Result != "refused" || a.Error.Code != "invalid_caddyfile" {
		t.Fatalf("too large: %+v %v", a, err)
	}
	if a, err := call("# \xfc\n"+two, control.Request{}); err == nil || a.Result != "refused" || a.Error.Code != "invalid_caddyfile" {
		t.Fatalf("not UTF-8: %+v %v", a, err)
	}
	// A text the gateway refuses before it reads it names the Caddyfile
	// that stays in force.
	if a, err := call(" \n", control.Request{}); err == nil || a.Result != "refused" || a.Error.Code != "invalid_caddyfile" || a.SHA256 != sum(two) {
		t.Fatalf("empty: %+v %v", a, err)
	}
	// A file that cannot be read is no Caddyfile to refuse.
	var unread bytes.Buffer
	var ans ingressAnswer
	if err := loadIngress(ctx, data, iotest.ErrReader(errors.New("is a directory")), control.Request{}, true, &unread); err == nil || json.Unmarshal(unread.Bytes(), &ans) != nil || ans.Result != "failed" || ans.Error == nil || ans.Error.Code != "no_file" || !strings.Contains(ans.Error.Message, "nothing was changed") {
		t.Fatalf("unreadable: %q %v", unread.String(), err)
	}
	// The largest Caddyfile fits into a request, whatever its bytes.
	big := two + "#" + strings.Repeat("<", 8<<20-len(two)-1)
	if a, err := call(big, control.Request{Check: true}); err != nil || a.Result != "accepted" {
		t.Fatalf("8 MiB of bytes that JSON writes as six: %+v %v", a.Error, err)
	}
	// The reload answers in the same form.
	var out bytes.Buffer
	if err := callIngress(ctx, data, "reload", control.Request{Op: control.OpIngressReload, Check: true}, true, &out); err != nil || !strings.Contains(out.String(), `"result":"accepted"`) {
		t.Fatalf("reload -check: %v %s", err, out.String())
	}
	// Back to the file of schild.yaml.
	out.Reset()
	if err := callIngress(ctx, data, "reload", control.Request{Op: control.OpIngressReload, File: true}, true, &out); err != nil || !strings.Contains(out.String(), `"result":"loaded"`) || !strings.Contains(out.String(), sum(string(text))) {
		t.Fatalf("reload -file: %v %s", err, out.String())
	}
	if err := ingressNotSent("load", true, &out, "no_file", os.ErrNotExist); err == nil || !strings.Contains(out.String(), `"code":"no_file"`) {
		t.Fatalf("an error of the command: %s", out.String())
	}
}

// With -json among the arguments a usage error prints one object, wherever
// the flag stands and whatever else is wrong (FEAT-01).
func TestIngressFlagErrors(t *testing.T) {
	for args, want := range map[string]bool{
		"-json -bogus x":      true,
		"-bogus -json x":      true,
		"x -json":             true,
		"-json=1 -bogus x":    true,
		"-json=TRUE -bogus x": true,
		"--json -bogus x":     true,
		"-json=maybe x":       true,
		"-json=false -bogus":  false,
		"-bogus x":            false,
		"-- -json":            false,
		"-data -json":         true,
	} {
		if got := wantsJSON(strings.Fields(args)); got != want {
			t.Errorf("wantsJSON(%q) = %v, want %v", args, got, want)
		}
	}
	var out bytes.Buffer
	code, done := ingressFlagError(errors.New("flag provided but not defined: -bogus"), []string{"-json", "-bogus", "x"}, &out)
	var a ingressAnswer
	if code != 2 || !done || strings.Count(out.String(), "\n") != 1 || json.Unmarshal(out.Bytes(), &a) != nil || a.Result != "failed" || a.Error == nil || a.Error.Code != "usage" {
		t.Fatalf("%d %v %q", code, done, out.String())
	}
	out.Reset()
	if code, done := ingressFlagError(errors.New("bad"), []string{"-bogus"}, &out); code != 2 || !done || out.Len() != 0 {
		t.Fatalf("without -json: %d %v %q", code, done, out.String())
	}
	if code, done := ingressFlagError(flag.ErrHelp, []string{"-json", "-h"}, &out); code != 0 || !done || out.Len() != 0 {
		t.Fatalf("-h: %d %v %q", code, done, out.String())
	}
	if code, done := ingressFlagError(nil, []string{"-json"}, &out); code != 0 || done {
		t.Fatalf("no error: %d %v", code, done)
	}
}

// -check is an operation of its own: a gateway that does not know it
// answers that, and does not take it for a reload.
func TestIngressCheckIsNoReloadForAnOldGateway(t *testing.T) {
	data := shortDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ops []string
	srv, err := control.Listen(ctx, data, func(_ context.Context, req control.Request) control.Response {
		ops = append(ops, req.Op)
		if req.Op == control.OpIngressReload {
			return control.Response{OK: true, Websites: 1}
		}
		return control.Response{Error: "unknown operation"}
	}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var out bytes.Buffer
	err = callIngress(ctx, data, "reload", control.Request{Op: control.OpIngressReload, Check: true}, true, &out)
	if err == nil || !strings.Contains(out.String(), `"code":"unsupported"`) || len(ops) != 1 || ops[0] != control.OpIngressReloadCheck {
		t.Fatalf("%v %q %v", err, out.String(), ops)
	}
}
