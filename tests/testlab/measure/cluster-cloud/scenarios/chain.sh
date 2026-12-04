#!/bin/sh
# Runs the named scenarios one after the other on load-1, detached from any login (scenarios/run.sh detach). TEST ONLY.
# A name may carry arguments after colons: c2d:5:50000 runs `c2d.py 5 50000` and writes results/c2d-5-50000.log.
cd /opt/mvp39 || exit 1
ulimit -n 65536
for s in "$@"; do
  name="${s%%:*}"
  args=""; [ "$name" = "$s" ] || args="$(echo "${s#*:}" | tr ':' ' ')"
  echo "$(date -u +%FT%TZ) start $s" >> results/chain.log
  python3 -u "$name.py" $args > "results/$(echo "$s" | tr ':,' '--').log" 2>&1
  echo "$(date -u +%FT%TZ) end $s exit $?" >> results/chain.log
done
