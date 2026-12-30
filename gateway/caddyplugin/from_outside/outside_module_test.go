package from_outside

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	gatewayModule  = "github.com/deutschland-schild/schild/gateway"
	contractModule = "github.com/deutschland-schild/schild/contract"
)

// outsideModule is a Go module that is no part of this repository, as xcaddy makes one: its
// programs import the packages of Schild, and Go refuses what lies in internal.
type outsideModule struct{ dir string }

// newOutsideModule makes the module with a program for each name of programs, which has the core
// and the packages it lists. The versions are those of the gateway, so that nothing is downloaded.
// replaced are further Go modules, as "module path" -> "folder".
func newOutsideModule(t *testing.T, programs map[string][]string, replaced map[string]string) *outsideModule {
	t.Helper()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	m := &outsideModule{dir: t.TempDir()}

	goMod := regexp.MustCompile(`(?m)^module .*$`).ReplaceAllString(readFile(t, root, "gateway/go.mod"), "module example.com/own_caddy")
	goMod += fmt.Sprintf("\nreplace %s => %s\n", contractModule, filepath.Join(root, "contract"))
	goMod += fmt.Sprintf("\nrequire %s v0.0.0\nreplace %[1]s => %s\n", gatewayModule, filepath.Join(root, "gateway"))
	for path, folder := range replaced {
		goMod += fmt.Sprintf("\nrequire %s v0.0.0\nreplace %[1]s => %s\n", path, folder)
	}
	m.write(t, "go.mod", goMod)
	m.write(t, "go.sum", readFile(t, root, "gateway/go.sum")+readFile(t, root, "contract/go.sum")+readFile(t, root, "go.work.sum"))

	for name, packages := range programs {
		text := "package main\n\nimport (\n\tcaddycmd \"github.com/caddyserver/caddy/v2/cmd\"\n\n\t_ \"" + gatewayModule + "/caddyplugin\"\n"
		for _, pkg := range packages {
			text += "\t_ \"" + pkg + "\"\n"
		}
		m.write(t, name+"/main.go", text+")\n\nfunc main() { caddycmd.Main() }\n")
	}
	// The one command that may write go.mod: the builds after it run side by side.
	m.run(t, "list", "-mod=mod", "-deps", "./...")
	return m
}

func (m *outsideModule) write(t *testing.T, name, text string) {
	t.Helper()
	path := filepath.Join(m.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// run runs a go command in the module: without go.work, without network, and with the build cache
// that every other build uses too.
func (m *outsideModule) run(t *testing.T, args ...string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "go", args...)
	command.Dir = m.dir
	command.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=", "CGO_ENABLED=0")
	var problems bytes.Buffer
	command.Stderr = &problems
	if err := command.Run(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, problems.String())
	}
}

// build returns the path of the program. It has no debug information: linking takes half the time.
func (m *outsideModule) build(t *testing.T, program string) string {
	t.Helper()
	binary := filepath.Join(m.dir, "bin", program)
	m.run(t, "build", "-ldflags=-s -w", "-o", binary, "./"+program)
	return binary
}

func readFile(t *testing.T, folder, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(folder, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// ownCaddy is a Caddy of an outsideModule with a config, in a process of its own.
type ownCaddy struct {
	binary, dir string
	log         logOfProcess
}

// newOwnCaddy puts the Caddyfile that text returns next to an empty data directory. The directory
// has to be there: only the schild binary makes it, and the admin socket of --adapter schild is
// opened before the storage makes it.
func newOwnCaddy(t *testing.T, binary string, text func(dataDir string) string) *ownCaddy {
	t.Helper()
	dir, err := os.MkdirTemp("", "oc") // short enough for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dataDir := filepath.Join(dir, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &ownCaddy{binary: binary, dir: dir}
	c.writeCaddyfile(t, text(dataDir))
	return c
}

func (c *ownCaddy) writeCaddyfile(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, "Caddyfile"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (c *ownCaddy) command(args ...string) *exec.Cmd {
	command := exec.Command(c.binary, args...)
	command.Env = append(os.Environ(), "HOME="+c.dir, "XDG_CONFIG_HOME="+c.dir, "XDG_DATA_HOME="+c.dir)
	return command
}

// output runs a command that ends by itself.
func (c *ownCaddy) output(t *testing.T, args ...string) string {
	t.Helper()
	out, err := c.command(args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (c *ownCaddy) withConfig(command string) []string {
	return []string{command, "--config", filepath.Join(c.dir, "Caddyfile"), "--adapter", "schild"}
}

// start runs the gateway until the test ends, and returns when url answers 200. The end is a part
// of the test: SIGTERM has to end it without an error.
func (c *ownCaddy) start(t *testing.T, url string) {
	t.Helper()
	process := c.command(c.withConfig("run")...)
	process.Stdout, process.Stderr = &c.log, &c.log
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- process.Wait() }()
	running := true
	t.Cleanup(func() {
		if !running {
			return
		}
		_ = process.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("the gateway ended with %v\n%s", err, c.log.String())
			}
		case <-time.After(30 * time.Second):
			_ = process.Process.Kill()
			t.Errorf("the gateway does not end\n%s", c.log.String())
		}
	})
	for deadline := time.Now().Add(time.Minute); ; {
		if status, _, err := visit(t, url); err == nil && status == http.StatusOK {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("%s: status %d, %v\n%s", url, status, err, c.log.String())
		}
		select {
		case err := <-ended:
			running = false
			t.Fatalf("the gateway does not start: %v\n%s", err, c.log.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func visit(t *testing.T, url string) (status int, body string, err error) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	return response.StatusCode, string(text), err
}

// logOfProcess is what the process wrote so far.
type logOfProcess struct {
	lock sync.Mutex
	text bytes.Buffer
}

func (l *logOfProcess) Write(p []byte) (int, error) {
	l.lock.Lock()
	defer l.lock.Unlock()
	return l.text.Write(p)
}

func (l *logOfProcess) String() string {
	l.lock.Lock()
	defer l.lock.Unlock()
	return l.text.String()
}
