# shellcheck shell=bash
# The Go tests of the gateway. Source it in the folder gateway/.
#
# The packages whose tests run whole gateways are the folder test of internal/core and of a feature.
# The list comes from the folders, so a new one is picked up. Their tests wait for real time, and most
# cannot run in parallel inside one process (issue #57). So the tests of such a package run as several
# processes side by side, from one test binary (internal/tools/splittest).
# `go test ./internal/core/test` works as well and runs them in one process.

package_timeout=25m # of every other package
split_timeout=15m   # of each run of splittest, below the limit of the CI jobs: a test that hangs shows its stacks
split_procs=4       # the cores of a hosted runner
split_batch=32      # tests per process: it keeps the memory of every test (11 GiB for 112 with -race)

# packages_without_whole_gateway [PATTERN...]: the packages that go test runs as usual.
packages_without_whole_gateway() {
  go list "${@:-./...}" | grep -vE '/(internal/core|feature/[^/]+)/test$'
}

# whole_gateway_tests parallel|sequential [FLAGS...]: runs every package and names those that failed.
whole_gateway_tests() {
  local kind=$1 failed='' package
  shift
  for package in ./internal/core/test ./feature/*/test; do
    go run ./internal/tools/splittest -procs "$split_procs" -batch "$split_batch" "$@" -timeout "$split_timeout" \
      -pkg "$package" -only "$kind" || failed="$failed $package"
  done
  if [ -n "$failed" ]; then
    echo "gateway: $kind tests FAILED in$failed, see the lines of splittest above" >&2
    return 1
  fi
}

# has_flag FLAG [ARGS...]: reports whether FLAG appears in ARGS.
has_flag() {
  local want=$1 arg
  shift
  for arg in "$@"; do
    if [ "$arg" = "$want" ]; then
      return 0
    fi
  done
  return 1
}

# go_test_gateway_packages [FLAGS...]: runs every non-whole-gateway package of the module.
go_test_gateway_packages() {
  local packages
  packages=$(packages_without_whole_gateway)
  if has_flag -race "$@"; then
    # from_outside shells out to `CGO_ENABLED=0 go build` for ~30 external Caddy binaries,
    # so running it under -race adds no race coverage while contending with parallel -race
    # whole-gateway tests on the 4-core runner. The `go` job runs it in full.
    packages=$(grep -vE '/caddyplugin/from_outside$' <<<"$packages")
  fi
  # shellcheck disable=SC2086 # a list of packages
  go test -timeout "$package_timeout" "$@" $packages
}

# go_test_gateway [FLAGS...]: every test of the module. All parts run to their end, also when one fails.
#   1. The parallel tests of whole gateways next to all other packages.
#   2. The sequential ones after both: some measure time and fail when others take the CPU.
go_test_gateway() {
  local others=0 parallel=0 sequential=0 pid
  whole_gateway_tests parallel "$@" &
  pid=$!
  go_test_gateway_packages "$@" || others=$?
  wait "$pid" || parallel=$?
  whole_gateway_tests sequential "$@" || sequential=$?
  if [ "$others" != 0 ]; then
    echo "gateway: a package that runs no whole gateway FAILED (status $others), see go test above" >&2
  fi
  [ "$others" = 0 ] && [ "$parallel" = 0 ] && [ "$sequential" = 0 ]
}
