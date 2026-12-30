// Package host_commands is the local control path of a running schild gateway
// (FEAT-12 addendum, ADR-0011): Caddy's admin API on a unix socket in the data
// directory that only the owner of the gateway process (and root) can reach,
// plus an exclusive lock file that tells host commands whether a gateway uses
// the data directory right now.
//
//	<data>/gateway.lock          held (flock) by `schild run` while it runs
//	<data>/caddy-admin.sock      0600, the admin API of Caddy with the route Route
//
// The control path is never reachable over the network, the dashboard or the
// agent API. What goes over it belongs to the features: each declares its operations and their
// messages (Operation), and this package only carries them.
package host_commands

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

// ErrLocked means another process holds the gateway lock of the data
// directory (a running gateway or a host command that writes the store).
var ErrLocked = errors.New("control: data directory is locked by another schild process")

// ErrUnavailable means no gateway answers on the control socket.
var ErrUnavailable = errors.New("control: no gateway answers on the control path")

// Request is what a command sends: the operation, and the message of its feature in Body.
type Request struct {
	Op string `json:"op"`
	// HostUser is the host account that ran the command, as the command saw
	// it ($SUDO_USER, else $USER): the actor of the audit entry the gateway
	// writes for the operation (contracts/audit.md section 4). A hint, not a
	// proof: whoever reaches the socket may name any account.
	HostUser string          `json:"host_user,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
}

// Response is the answer: the message of the feature in Body, or the reason of a refusal. A
// body may hold a secret, such as a setup code, so it is never logged.
type Response struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Body  json.RawMessage `json:"body,omitempty"`
}

// Route is the path of the host commands on Caddy's admin API: a POST with a
// Request, answered by a Response.
const Route = "/schild/control"

// Handler answers one request.
type Handler func(ctx context.Context, req Request) Response

// ProvidesHostCommands is a module that answers host commands.
type ProvidesHostCommands interface {
	HostCommands() []Command
}

// Command is a host command a module answers, made by Operation.AnsweredBy.
type Command struct {
	Op      string // Operation.Op
	Audit   string // Operation.Audit
	Handler Handler
}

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
	// maxRequest bounds one request. The largest is `schild lock on` with
	// every list of the access lock at its contract maximum (32 paths and
	// 16 exceptions of up to 255 bytes, 64 addresses): about 16 KiB.
	maxRequest = 64 << 10
	// maxAnswer bounds one answer. `schild lock status` holds every
	// protection in force, up to about 16 KiB per website.
	maxAnswer = 8 << 20
	// timeout bounds the work on one request.
	timeout = 30 * time.Second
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

// send sends req to the gateway of dataDir. It returns ErrUnavailable when no
// gateway answers on the socket.
//
// caddycmd.AdminAPIRequest does not fit: it takes no deadline, and it turns
// errors into text, so a command could not tell a missing permission from a
// gateway that is stopped.
func send(ctx context.Context, dataDir string, req Request) (Response, error) {
	client := http.Client{Timeout: timeout + 5*time.Second, Transport: &http.Transport{DisableKeepAlives: true,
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
