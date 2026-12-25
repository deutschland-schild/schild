package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// phases is how long the two phases of the run took: the sequential tests
// and then the parallel ones.
type phases struct {
	seqWall time.Duration
	parWall time.Duration
}

// buildTestBinary builds the test binary of the package into bin. It reports
// whether the package has any test: a package without test files gets no
// binary.
func buildTestBinary(ctx context.Context, o options, pkg goPackage, bin string) (bool, error) {
	progress("building the test binary of %s", pkg.ImportPath)
	args := append(append([]string{"test", "-c", "-o", bin}, o.build...), o.pkg)
	if _, err := goCmd(ctx, args...); err != nil {
		return false, err
	}
	if _, err := os.Stat(bin); err != nil {
		fmt.Printf("?   \t%s\t[no test files]\n", pkg.ImportPath)
		return false, nil
	}
	return true, nil
}

// selectTests asks the binary for its tests and the source for the ones that
// call Parallel. A name the source does not explain counts as sequential.
func selectTests(ctx context.Context, pkg goPackage, bin string, o options) ([]string, map[string]bool, error) {
	names, err := listTests(ctx, bin, pkg.Dir, o.runExpr)
	if err != nil {
		return nil, nil, err
	}
	callers, err := pkg.parallelTests()
	if err != nil {
		return nil, nil, err
	}
	return names, callers, nil
}

// splitTests divides the names into the sequential and the parallel tests.
// selected is what -only leaves: all names, or the one kind it asks for.
func splitTests(names []string, callers map[string]bool, only string) (sequential, parallel, selected []string) {
	for _, n := range names {
		if callers[n] {
			parallel = append(parallel, n)
		} else {
			sequential = append(sequential, n)
		}
	}
	selected = names
	switch only {
	case "sequential":
		parallel, selected = nil, sequential
	case "parallel":
		sequential, selected = nil, parallel
	}
	return sequential, parallel, selected
}

// startRunner makes the runner of the run and the deadline of the package.
// A limit below 1 means none: the test binaries get no limit either.
func startRunner(ctx context.Context, o options, bin, dir string) (*runner, context.Context, context.CancelFunc) {
	r := &runner{o: o, bin: bin, dir: dir, start: time.Now(), finished: map[string]result{}, running: map[string]running{}, peak: map[string]int64{}}
	if o.timeout <= 0 {
		return r, ctx, func() {}
	}
	// The test binaries end by themselves at the limit; this is for one
	// that does not.
	ctx, cancel := context.WithDeadline(ctx, r.start.Add(o.timeout+15*time.Second))
	return r, ctx, cancel
}

// runSequential runs the sequential tests: N processes take one test after
// the other from one queue. It returns how long every process worked.
func runSequential(ctx context.Context, r *runner, procs int, names []string) []time.Duration {
	queue := make(chan string)
	busy := make([]time.Duration, procs)
	var wg sync.WaitGroup
	for w := 0; w < procs; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range queue {
				busy[w] += r.process(ctx, w, fmt.Sprintf("process %d", w+1), name, []string{name})
			}
		}()
	}
	for _, name := range names {
		queue <- name
	}
	close(queue)
	wg.Wait()
	return busy
}

// runParallel runs the parallel tests in batches, one process after the
// other. It returns how long they ran together.
func runParallel(ctx context.Context, r *runner, procs int, sequential int, sequentialWall time.Duration, names []string, batches [][]string) time.Duration {
	if len(names) == 0 {
		return 0
	}
	if sequential > 0 {
		progress("the sequential tests ended after %s", sequentialWall.Round(time.Second))
	}
	progress("the %d parallel tests start, in %d processes one after the other", len(names), len(batches))
	var wall time.Duration
	for i, b := range batches {
		process := fmt.Sprintf("parallel %d of %d", i+1, len(batches))
		wall += r.process(ctx, procs, process, fmt.Sprintf("%d parallel tests", len(b)), b)
	}
	progress("the parallel tests ended after %s", wall.Round(time.Second))
	return wall
}

// totals sums the times of the tests that ran, the sequential and the
// parallel ones, and names the tests that did not finish. r.mu is held.
func (r *runner) totals(names []string, callers map[string]bool) (seqSum, parSum float64, missing []string) {
	for _, n := range names {
		res, done := r.finished[n]
		if !done {
			missing = append(missing, n)
		}
		if callers[n] {
			parSum += res.seconds
		} else {
			seqSum += res.seconds
		}
	}
	return seqSum, parSum, missing
}

// report prints the summary of the run and returns whether it passed.
func (r *runner) report(o options, pkg goPackage, names []string, callers map[string]bool, sequential, parallel []string, batches [][]string, p phases, busy []time.Duration) bool {
	seqSum, parSum, missing := r.totals(names, callers)
	if len(missing) > 0 {
		r.failed = true
		fmt.Printf("--- %d tests did not finish: %s\n", len(missing), strings.Join(missing, " "))
		progress("FAIL: %d tests did not finish", len(missing))
	}
	what := map[string]string{"": "", "sequential": ", the sequential tests", "parallel": ", the parallel tests"}[o.only]
	r.printPhases(sequential, parallel, len(batches), seqSum, parSum, p, busy)
	r.printSlowest(names)
	total := time.Since(r.start).Seconds()
	if r.failed {
		fmt.Printf("FAIL\t%s%s\t%.3fs\n", pkg.ImportPath, what, total)
		return false
	}
	fmt.Printf("ok  \t%s%s\t%.3fs\n", pkg.ImportPath, what, total)
	return true
}

// printPhases prints one line each for the tests, their time and the memory.
func (r *runner) printPhases(sequential, parallel []string, batchCount int, seqSum, parSum float64, p phases, busy []time.Duration) {
	var b []string
	for _, d := range busy {
		b = append(b, d.Round(time.Second).String())
	}
	if len(sequential) > 0 {
		fmt.Printf("    sequential: %d tests of %.0fs together in %s; the processes worked %s\n", len(sequential), seqSum, p.seqWall.Round(time.Second), strings.Join(b, ", "))
	}
	if len(parallel) > 0 {
		fmt.Printf("    parallel:   %d tests of %.0fs together in %s, in %d processes one after the other\n", len(parallel), parSum, p.parWall.Round(time.Second), batchCount)
	}
	fmt.Printf("    memory:     %d MiB at most in a process of a sequential test, %d MiB in a process of parallel tests\n", r.peak["sequential"], r.peak["parallel"])
}

// printSlowest names the five slowest tests of the run.
func (r *runner) printSlowest(names []string) {
	slow := append([]string(nil), names...)
	sort.SliceStable(slow, func(i, j int) bool { return r.finished[slow[i]].seconds > r.finished[slow[j]].seconds })
	var top []string
	for _, n := range slow[:min(5, len(slow))] {
		top = append(top, fmt.Sprintf("%s %.0fs", n, r.finished[n].seconds))
	}
	fmt.Printf("    slowest:    %s\n", strings.Join(top, ", "))
}
