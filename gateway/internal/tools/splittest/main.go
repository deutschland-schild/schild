// Command splittest runs the tests of one package as several processes side
// by side. It is for a package whose tests wait for real time and cannot all
// run in parallel inside one process (internal/core: issue #57).
//
//	go run ./internal/tools/splittest [-procs N] [-batch M] [-only sequential|parallel] [-pkg ./internal/core/test] [flags of go test]
//
// The flags of go test are passed on: those of the build (-race, -tags) to
// the one build of the test binary, the others (-short, -run, -v, -timeout)
// to every run of it.
//
// How the tests are split:
//
//   - The binary lists its tests (-test.list). That list is the only source
//     of names: a test is run because the binary holds it, so a new test
//     takes part without anybody doing anything.
//   - A test whose function calls Parallel (t.Parallel, apptest.Parallel) is a
//     parallel test, every other one is sequential. This is read from the
//     source of the package. A name the source does not explain counts as
//     sequential, which is the safe side.
//   - The sequential tests wait in one queue. N processes work at it: each
//     takes the next test, runs it in a process of its own and comes back.
//     No table of times is needed for the balance, and a test is taken
//     exactly once because it is taken from a queue.
//   - Then the parallel tests run, as go test runs them, in processes of at
//     most M tests (-batch, default 32), one process after the other. They
//     start when the queue is empty, so a sequential test still never meets
//     the parallel ones (see the package comment of apptest). The batches
//     bound the memory: a process keeps memory of every test it ran, and
//     one process for the 112 parallel tests of internal/core held 11 GiB
//     under the race detector, on a runner with 16.
//
// With -only the tool runs one of the two kinds. mise/lib/go-test.sh uses it: the
// parallel tests run next to the other packages of the module, the
// sequential ones when those ended. Among the sequential tests are the ones
// that measure (a count in a window of real time, an upper bound for a
// duration); they failed when the other packages took the CPU.
//
// What the log shows while it runs, one line each on stderr, unbuffered: a
// sequential test that starts, every test that ends (result, process,
// duration), the start and the end of the parallel phase, and every 30 s
// the tests that run now. So the log of a run that was cancelled names the
// tests that were running. The output of a process is kept and printed in
// one piece when the process failed (with -v: always).
//
// The limit of go test (-timeout) holds for the package as a whole and
// counts from the first test, not from the build: every process gets what
// is left of it, and a test that is still running then ends with the stacks
// of its goroutines. A process that does not end by itself 15 s later gets
// SIGQUIT (stacks again), and is killed 10 s after that. The same happens
// when this tool is interrupted. A child of a test that keeps the output
// open does not hold the tool: it stops reading 10 s after the test binary
// ended.
//
// Every process gets a block of ports of its own (testport,
// SCHILD_TESTPORT_BLOCK): two processes never draw the same port, and none
// draws a port of a test binary that go test runs at the same time.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// buildFlags are the flags of go test that change the build; true: the flag
// takes a value. Every other flag belongs to the test binary.
var buildFlags = map[string]bool{
	"race": false, "msan": false, "asan": false, "cover": false, "trimpath": false, "a": false, "x": false,
	"tags": true, "ldflags": true, "gcflags": true, "asmflags": true, "covermode": true, "coverpkg": true, "mod": true,
}

// boolFlags are the flags of a test binary that take no value.
var boolFlags = map[string]bool{"short": true, "v": true, "failfast": true, "benchmem": true, "fullpath": true}

type options struct {
	procs   int
	batch   int    // parallel tests per process at most; 0: all in one
	only    string // "", sequential or parallel: the tests to run
	pkg     string
	timeout time.Duration
	verbose bool
	build   []string // for go test -c and go list
	run     []string // for the test binary, as -test.x
	runExpr string   // -run, applied to the list of names
}

func main() {
	o, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "splittest:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ok, err := run(ctx, o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "splittest:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

type goPackage struct {
	Dir, ImportPath           string
	TestGoFiles, XTestGoFiles []string
}

func run(ctx context.Context, o options) (bool, error) {
	out, err := goCmd(ctx, append(append([]string{"list", "-json"}, o.build...), o.pkg)...)
	if err != nil {
		return false, err
	}
	var pkg goPackage
	if err := json.Unmarshal(out, &pkg); err != nil {
		return false, fmt.Errorf("go list %s: %v (one package is expected)", o.pkg, err)
	}
	tmp, err := os.MkdirTemp("", "splittest-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "pkg.test")
	buildBegan := time.Now()
	hasTests, err := buildTestBinary(ctx, o, pkg, bin)
	if err != nil {
		return false, err
	}
	// A package without test files passed: the build printed the note.
	if !hasTests {
		return true, nil
	}
	names, callers, err := selectTests(ctx, pkg, bin, o)
	if err != nil {
		return false, err
	}
	sequential, parallel, names := splitTests(names, callers, o.only)
	procs := min(o.procs, max(1, len(sequential)))
	progress("built in %s. %d tests: %d sequential in %d processes, then %d parallel; limit %s from now",
		time.Since(buildBegan).Round(time.Second), len(names), len(sequential), procs, len(parallel), o.timeout)

	r, ctx, cancel := startRunner(ctx, o, bin, pkg.Dir)
	defer cancel()
	watchDone := make(chan struct{})
	defer close(watchDone)
	go r.watch(ctx, watchDone)

	// Phase 1: the queue of the sequential tests.
	busy := runSequential(ctx, r, procs, sequential)
	seqWall := time.Since(r.start)
	// Phase 2: the parallel tests, in one process.
	batches := split(parallel, o.batch)
	parWall := runParallel(ctx, r, procs, len(sequential), seqWall, parallel, batches)

	p := phases{seqWall: seqWall, parWall: parWall}
	return r.report(o, pkg, names, callers, sequential, parallel, batches, p, busy), nil
}

// split deals names out to as few lists as hold at most size each (size 0:
// one list). The lists are of about the same length, and neighbours in the
// order of the names go to different lists.
func split(names []string, size int) [][]string {
	if len(names) == 0 {
		return nil
	}
	n := 1
	if size > 0 {
		n = (len(names) + size - 1) / size
	}
	out := make([][]string, n)
	for i, name := range names {
		out[i%n] = append(out[i%n], name)
	}
	return out
}

func goCmd(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return out, nil
}

// listTests asks the binary for what it runs: tests, fuzz targets (their
// seeds run as tests) and examples, no benchmarks.
func listTests(ctx context.Context, bin, dir, expr string) ([]string, error) {
	if expr == "" {
		expr = ".*"
	}
	cmd := exec.CommandContext(ctx, bin, "-test.list", expr)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list of tests: %v", err)
	}
	var names []string
	seen := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if !regexp.MustCompile(`^(Test|Fuzz|Example)\w*$`).MatchString(l) || seen[l] {
			continue
		}
		seen[l] = true
		names = append(names, l)
	}
	sort.Strings(names)
	return names, nil
}

// parallelTests are the test functions of the package that call Parallel
// themselves (not in a subtest).
func (p goPackage) parallelTests() (map[string]bool, error) {
	out := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range append(append([]string(nil), p.TestGoFiles...), p.XTestGoFiles...) {
		file, err := parser.ParseFile(fset, filepath.Join(p.Dir, f), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncLit:
					return false // a subtest or a goroutine
				case *ast.CallExpr:
					switch f := x.Fun.(type) {
					case *ast.Ident:
						out[fn.Name.Name] = out[fn.Name.Name] || f.Name == "Parallel"
					case *ast.SelectorExpr:
						out[fn.Name.Name] = out[fn.Name.Name] || f.Sel.Name == "Parallel"
					}
				}
				return true
			})
		}
	}
	return out, nil
}

type result struct{ seconds float64 }

// running is a test a process works at now.
type running struct {
	process string
	since   time.Time
}

type runner struct {
	o        options
	bin, dir string
	start    time.Time

	mu       sync.Mutex // the output and what follows
	failed   bool
	finished map[string]result
	running  map[string]running
	// overLimit: the limit of the package passed before a process started.
	overLimit bool
	// peak is the largest memory a process of a kind held (resident set, in
	// MiB), by "sequential" and "parallel".
	peak map[string]int64
}

// residentMiB is the largest resident set of a process that ended. The
// kernel counts it in KiB on Linux and in bytes on macOS.
func residentMiB(st *os.ProcessState) int64 {
	ru, ok := st.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss) >> 20
	}
	return int64(ru.Maxrss) >> 10
}

// progress writes one line of the run to stderr, at once.
func progress(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "splittest: "+format+"\n", a...)
}

// runningNow names the tests that run, the oldest first. r.mu is held.
func (r *runner) runningNow() string {
	var names []string
	for n := range r.running {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return r.running[names[i]].since.Before(r.running[names[j]].since) })
	for i, n := range names {
		names[i] = fmt.Sprintf("%s (%s, %s)", n, r.running[n].process, time.Since(r.running[n].since).Round(time.Second))
	}
	if len(names) == 0 {
		return "no test"
	}
	return strings.Join(names, ", ")
}

// watch says every 30 s which tests run, and once when the run is
// interrupted or passed its limit.
func (r *runner) watch(ctx context.Context, done <-chan struct{}) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	stop := ctx.Done()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			r.mu.Lock()
			progress("after %s, running: %s", time.Since(r.start).Round(time.Second), r.runningNow())
			r.mu.Unlock()
		case <-stop:
			select {
			case <-done: // the run is over, its end cancels ctx as well
				return
			default:
			}
			stop = nil
			why := "interrupted"
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				why = fmt.Sprintf("the limit of %s is over and a process did not end by itself", r.o.timeout)
			}
			r.mu.Lock()
			r.failed = true
			progress("FAIL: %s after %s. Running: %s. The processes get SIGQUIT and print their stacks", why, time.Since(r.start).Round(time.Second), r.runningNow())
			r.mu.Unlock()
		}
	}
}

var (
	// Lines of a test binary with -test.v about a test function (no
	// subtest: its name has a slash, and its result line is indented).
	startedLine  = regexp.MustCompile(`^=== (?:RUN|CONT) +(\w+)$`)
	pausedLine   = regexp.MustCompile(`^=== PAUSE (\w+)$`)
	finishedLine = regexp.MustCompile(`^--- (PASS|FAIL|SKIP): (\w+) \(([0-9.]+)s\)$`)
)

// output keeps what a process writes and follows its tests line by line.
type output struct {
	r        *runner
	process  string
	announce bool // say when a test starts (the sequential ones)
	all      bytes.Buffer
	line     []byte
}

func (o *output) Write(p []byte) (int, error) {
	o.r.mu.Lock()
	defer o.r.mu.Unlock()
	o.all.Write(p)
	for _, c := range p {
		if c != '\n' {
			o.line = append(o.line, c)
			continue
		}
		o.read(string(o.line))
		o.line = o.line[:0]
	}
	return len(p), nil
}

func (o *output) read(line string) {
	r := o.r
	if m := startedLine.FindStringSubmatch(line); m != nil {
		if _, known := r.running[m[1]]; !known {
			r.running[m[1]] = running{process: o.process, since: time.Now()}
			if o.announce {
				progress("start %s (%s)", m[1], o.process)
			}
		}
	} else if m := pausedLine.FindStringSubmatch(line); m != nil {
		delete(r.running, m[1])
	} else if m := finishedLine.FindStringSubmatch(line); m != nil {
		delete(r.running, m[2])
		sec, _ := strconv.ParseFloat(m[3], 64)
		r.finished[m[2]] = result{seconds: sec}
		word := map[string]string{"PASS": "ok  ", "FAIL": "FAIL", "SKIP": "skip"}[m[1]]
		progress("%s  %s (%s) %ss", word, m[2], o.process, m[3])
	}
}

// process runs the named tests in one process and returns how long it ran.
// slot numbers its block of ports; what names the tests in a message.
func (r *runner) process(ctx context.Context, slot int, process, what string, names []string) time.Duration {
	left := r.o.timeout - time.Since(r.start)
	if ctx.Err() != nil || (r.o.timeout > 0 && left < time.Second) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.overLimit {
			msg := fmt.Sprintf("the limit of %s for the package is over or the run was interrupted, the tests left are not started (first: %s)", r.o.timeout, what)
			fmt.Printf("--- FAIL: %s\n", msg)
			progress("FAIL: %s", msg)
		}
		r.failed, r.overLimit = true, true
		return 0
	}
	args := []string{"-test.v", "-test.run=^(" + strings.Join(names, "|") + ")$"}
	if r.o.timeout > 0 {
		args = append(args, "-test.timeout="+left.Round(time.Second).String())
	} else {
		args = append(args, "-test.timeout=0")
	}
	args = append(args, r.o.run...)
	cmd := exec.CommandContext(ctx, r.bin, args...)
	cmd.Dir = r.dir
	// The ports of a process: a block of its own (testport).
	cmd.Env = append(os.Environ(), "SCHILD_TESTPORT_BLOCK="+strconv.Itoa(slot))
	// A test binary that passed its limit prints the stacks and exits by
	// itself. One that did not, or an interrupt of this tool: SIGQUIT, so
	// the Go runtime prints the stacks, and a kill 10 s later. The same 10 s
	// bound the wait for the output when a child of a test keeps it open.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGQUIT) }
	cmd.WaitDelay = 10 * time.Second
	out := &output{r: r, process: process, announce: len(names) == 1}
	cmd.Stdout, cmd.Stderr = out, out
	began := time.Now()
	err := cmd.Run()
	took := time.Since(began)

	r.mu.Lock()
	defer r.mu.Unlock()
	if cmd.ProcessState != nil {
		kind := "sequential"
		if strings.HasPrefix(process, "parallel") {
			kind = "parallel"
		}
		r.peak[kind] = max(r.peak[kind], residentMiB(cmd.ProcessState))
	}
	var cut []string // tests of this process that did not end
	for n, t := range r.running {
		if t.process == process {
			cut = append(cut, n)
			delete(r.running, n)
		}
	}
	sort.Strings(cut)
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// The tests passed; something they started still holds the output.
		progress("note: %s ended, but a process it started kept its output open for 10 s more", what)
		err = nil
	}
	switch {
	case err != nil:
		r.failed = true
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			out.all.WriteString(err.Error() + "\n")
		}
		during := ""
		if len(cut) > 0 {
			during = " while running " + strings.Join(cut, ", ")
		}
		progress("FAIL: the process of %s (%s) ended after %s with %v%s; its output follows on stdout", what, process, took.Round(time.Millisecond), err, during)
		fmt.Printf("--- FAIL: %s (%s) after %s: %v%s. Its output:\n%s--- end of the output of %s (%s)\n", what, process, took.Round(time.Millisecond), err, during, out.all.String(), what, process)
	case r.o.verbose:
		fmt.Printf("%s", out.all.String())
	}
	return took
}
