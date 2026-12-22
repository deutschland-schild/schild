// Package control is the local control path of a running schild gateway
// (FEAT-12 addendum, ADR-0011): Caddy's admin API on a unix socket in the data
// directory that only the owner of the gateway process (and root) can reach,
// plus an exclusive lock file that tells host commands whether a gateway uses
// the data directory right now.
//
//	<data>/gateway.lock          held (flock) by `schild run` while it runs
//	<data>/caddy-admin.sock      0600, the admin API of Caddy with the route Route
//
// The control path is never reachable over the network, the dashboard or the
// agent API. Its operations are the dashboard access reset of
// `schild dashboard reset-password`, the sync and reset of a rule repository
// of `schild rules sync` and `schild rules reset` (FEAT-02, ADR-0003, ADR-0004) and the
// access lock of `schild lock` (FEAT-09). `schild ingress reload` and `schild
// ingress load` (FEAT-01) change the Caddyfile that runs.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// OpResetDashboard removes the dashboard users and sessions and returns a new
// one-time setup code.
const OpResetDashboard = "dashboard_reset_password"

// OpDrain takes a node of a group out of traffic and stops it (`schild
// cluster drain`, ADR-0010): the readiness answer turns to 503 at once, the
// gateway stops after cluster.drain.delay_s like on SIGTERM.
const OpDrain = "cluster_drain"

// OpSetupCode returns the first-run setup code again while no dashboard
// password is set (`schild dashboard setup-code`). It changes nothing.
const OpSetupCode = "dashboard_setup_code"

// OpRulesSync loads what a rule repository's source has now (local: rules.d,
// crowdsec: the hub) and swaps the WAF without a restart.
const OpRulesSync = "rules_sync"

// OpRulesReset goes back to the rules of the image (crowdsec only).
const OpRulesReset = "rules_reset"

// OpIngressReload loads the Caddyfile again and swaps the running one
// without a restart (`schild ingress reload`, FEAT-01).
const OpIngressReload = "ingress_reload"

// OpIngressLoad is OpIngressReload for a Caddyfile that comes with the
// request (`schild ingress load`, FEAT-01): the gateway checks it, keeps it in
// its data directory and swaps the running one.
const OpIngressLoad = "ingress_load"

// OpIngressReloadCheck and OpIngressLoadCheck run the checks of the two and
// change nothing (--check). Operations of their own: a gateway that does not
// know --check answers "unknown operation" and does not reload.
const (
	OpIngressReloadCheck = "ingress_reload_check"
	OpIngressLoadCheck   = "ingress_load_check"
)

// IngressOp reports whether op is one of the four operations on the
// Caddyfile, and whether it is a check.
func IngressOp(op string) (ingress, load, check bool) {
	switch op {
	case OpIngressReload:
		return true, false, false
	case OpIngressLoad:
		return true, true, false
	case OpIngressReloadCheck:
		return true, false, true
	case OpIngressLoadCheck:
		return true, true, true
	}
	return false, false, false
}

// OpAccessSet, OpAccessRemove and OpAccessList are `schild lock on`, `off`
// and `status` (FEAT-09): the access lock of a website, also when the
// dashboard is not reachable.
const (
	OpAccessSet    = "access_set"
	OpAccessRemove = "access_remove"
	OpAccessList   = "access_list"
)

// AccessSet is the protection `schild lock on` sets. An empty Password keeps
// the stored one.
type AccessSet struct {
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths,omitempty"`
	Except      []string `json:"except,omitempty"`
	Password    string   `json:"password,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	OwnNetworks bool     `json:"own_networks"`
	Message     string   `json:"message,omitempty"`
}

// AccessInfo is one protection in force, as `schild lock status` shows it.
type AccessInfo struct {
	Website     string   `json:"website"`
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths,omitempty"`
	Except      []string `json:"except,omitempty"`
	Password    bool     `json:"password"`
	Addresses   []string `json:"addresses,omitempty"`
	OwnNetworks bool     `json:"own_networks"`
	// Maintenance: this line is the maintenance mode of the website (FEAT-09),
	// not a protection.
	Maintenance bool `json:"maintenance,omitempty"`
}

// ErrLocked means another process holds the gateway lock of the data
// directory (a running gateway or a host command that writes the store).
var ErrLocked = errors.New("control: data directory is locked by another schild process")

// ErrUnavailable means no gateway answers on the control socket.
var ErrUnavailable = errors.New("control: no gateway answers on the control path")

// Request is one control request.
type Request struct {
	Op string `json:"op"`
	// HostUser is the host account that ran the command, as the command saw
	// it ($SUDO_USER, else $USER): the actor of the audit entry the gateway
	// writes for the operation (contracts/audit.md section 4). A hint, not a
	// proof: whoever reaches the socket may name any account.
	HostUser string `json:"host_user,omitempty"`
	// Website and Access: the access lock operations (FEAT-09).
	Website string     `json:"website,omitempty"`
	Access  *AccessSet `json:"access,omitempty"`
	// Repository: the rule operations (ADR-0004).
	Repository string `json:"repository,omitempty"`
	// Force: ingress_reload loads a Caddyfile that did not change, for what
	// it names besides itself (certificate files).
	Force bool `json:"force,omitempty"`
	// Caddyfile: the text of ingress_load.
	Caddyfile string `json:"caddyfile,omitempty"`
	// Check: ingress_reload and ingress_load run their checks and change
	// nothing.
	Check bool `json:"check,omitempty"`
	// File: ingress_reload reads ingress.caddyfile and drops a Caddyfile
	// that ingress_load sent.
	File bool `json:"file,omitempty"`
}

// Response is the answer. SetupCode is only ever sent back over the socket
// to the host command that asked; the gateway neither logs nor stores it in
// plain.
type Response struct {
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	SetupCode     string `json:"setup_code,omitempty"`
	UsersRemoved  int    `json:"users_removed"`
	SessionsEnded int    `json:"sessions_ended"`
	SetSource     string `json:"set_source,omitempty"`
	RulesLoaded   int    `json:"rules_loaded,omitempty"`
	// Unchanged: the source holds what runs, nothing was built.
	Unchanged bool `json:"unchanged,omitempty"`
	// Websites and Warnings: the Caddyfile that runs after ingress_reload.
	Websites int      `json:"websites,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	// Code, Checked and SHA256: the ingress operations. Code names a refusal
	// (app.Ingress...), SHA256 the Caddyfile text in force after the call.
	Code    string `json:"code,omitempty"`
	Checked bool   `json:"checked,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	// Access: the protections in force after an access operation (FEAT-09).
	Access []AccessInfo `json:"access,omitempty"`
	// Removed: access_remove ended a protection.
	Removed bool `json:"removed,omitempty"`
	// Stands: the change was made although OK is false; only its audit
	// entry could not be written (a change outside of schild.db, where the
	// two cannot be one transaction). Error says why.
	Stands bool `json:"stands,omitempty"`
}

// Route is the path of the host commands on Caddy's admin API: a POST with a
// Request, answered by a Response.
const Route = "/schild/control"

// Handler answers one request.
type Handler func(ctx context.Context, req Request) Response

// LockPath is the gateway lock file of dataDir.
func LockPath(dataDir string) string { return filepath.Join(dataDir, "gateway.lock") }

// SocketPath is the socket of Caddy's admin API in dataDir. `schild reload`
// and the host commands reach the gateway there.
func SocketPath(dataDir string) string { return filepath.Join(dataDir, "caddy-admin.sock") }

// Lock takes the gateway lock of dataDir without waiting. It returns
// ErrLocked when another process holds it. The lock ends with release or
// when the process exits.
func Lock(dataDir string) (release func(), err error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	return lockFile(LockPath(dataDir))
}

const (
	// maxRequest bounds one request. The largest is access_set with
	// every list of the access lock at its contract maximum (32 paths and
	// 16 exceptions of up to 255 bytes, 64 addresses): about 16 KiB.
	// ingress_load carries a Caddyfile of up to 8 MiB, and JSON writes some
	// bytes as six ("<", a control character).
	maxRequest = 49 << 20
	// maxAnswer bounds one answer. access_list holds every protection
	// in force, up to about 16 KiB per website.
	maxAnswer = 8 << 20
	// timeout bounds the work on one request.
	timeout = 30 * time.Second
	// reloadWait is how long Call waits for the answer to a reload of the
	// Caddyfile: with many websites the checks take longer than timeout.
	reloadWait = 10 * time.Minute
)

// Answer reads the Request of r, lets h work on it and writes the Response.
// An error means that r holds no Request; nothing is written then.
func Answer(w http.ResponseWriter, r *http.Request, h Handler) error {
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
		return errors.New("invalid request")
	}
	// A command that goes away does not stop a change halfway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	resp := h(ctx, req)
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(resp)
}

// Call sends req to the gateway of dataDir. It returns ErrUnavailable when no
// gateway answers on the socket.
//
// caddycmd.AdminAPIRequest does not fit: it takes no deadline, and it turns
// errors into text, so a command could not tell a missing permission from a
// gateway that is stopped.
func Call(ctx context.Context, dataDir string, req Request) (Response, error) {
	wait := timeout + 5*time.Second
	if ingress, _, _ := IngressOp(req.Op); ingress {
		wait = reloadWait
	}
	client := http.Client{Timeout: wait, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := new(net.Dialer).DialContext(ctx, "unix", SocketPath(dataDir))
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
			}
			return c, nil
		}}}
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1"+Route, bytes.NewReader(b))
	if err != nil {
		return Response{}, err
	}
	res, err := client.Do(hr)
	if err != nil {
		return Response{}, fmt.Errorf("control: no answer from the gateway: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusServiceUnavailable {
		return Response{}, fmt.Errorf("%w: it starts or stops", ErrUnavailable)
	}
	if res.StatusCode != http.StatusOK {
		return Response{}, fmt.Errorf("control: the gateway answered %s", res.Status)
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(&resp); err != nil {
		return Response{}, fmt.Errorf("control: unreadable answer: %w", err)
	}
	return resp, nil
}
