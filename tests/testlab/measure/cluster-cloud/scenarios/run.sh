#!/usr/bin/env bash
# Runs the measurement scenarios of MVP-39 against a lab that `../run.sh up` built. TEST ONLY.
#
#   scenarios/run.sh deploy          copy the scenarios, the load client and the facts they need to the load clients
#   scenarios/run.sh c1              run one scenario on load-1 and bring its checks back (c1 to c7, c11 to c17, c20 <N>)
#   scenarios/run.sh all             deploy, then every scenario in that order
#   scenarios/run.sh detach c2a c3   run the named scenarios in turn on load-1, detached: this machine may go offline
#   scenarios/run.sh fetch           bring the checks and logs of load-1 back
#   scenarios/run.sh learning end    end the learning period of every gateway (TEST ONLY, see learning.py); `learning status` shows it
#   scenarios/run.sh collect <dir>   merge the checks into <dir>/MVP-39-<name>.json (contracts/results.schema.json) and a table
#
# The scenarios run on load-1, inside the private network, so no timing crosses the line of the starting machine.
# load-1 gets the SSH key of the run (made for the run, removed with it) to reach the gateways as root: for the
# dashboard API on loopback and for the faults. Never part of `mise run test` or of a CI workflow.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LABDIR="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$HERE/../../../../.." && pwd)"
RUN_ID="${SCHILD_LAB_RUN:-lab}"
OUT="${SCHILD_LAB_OUT:-$LABDIR/out/$RUN_ID}"
ORDER="c1 c2a c2b c2c c2d c3 c4"

[ -f "$OUT/cluster.json" ] || { echo "run.sh: no $OUT/cluster.json; call ../run.sh up first" >&2; exit 2; }
SSH_OPTS=(-i "$OUT/id_ed25519" -o IdentitiesOnly=yes -o "UserKnownHostsFile=$OUT/known_hosts" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ServerAliveInterval=15)

addr() { python3 - "$OUT/cluster.json" "$1" <<'EOF'
import json, sys
print(" ".join(s["public_ipv4"] for s in json.load(open(sys.argv[1]))["servers"] if s["role"] == sys.argv[2]))
EOF
}

deploy() {
  local arch="${SCHILD_LAB_ARCH:-amd64}"
  mkdir -p "$OUT/build" "$OUT/results"
  (cd "$REPO/tests/testlab/measure/group-lab/loadgen" && GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=mod \
    go build -trimpath -o "$OUT/build/loadgen" ./main.go)
  # What the scenarios need to know, without a public address.
  python3 - "$OUT/cluster.json" > "$OUT/build/lab.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
short = lambda n: "-".join(n.split("-")[-2:])
pick = lambda role: [{"name": short(s["name"]), "ip": s["private_ip"]} for s in c["servers"] if s["role"] == role]
key = lambda s: int(s["name"].split("-")[-1])
print(json.dumps({"site": c["website"]["name"], "gateways": sorted(pick("gateway"), key=key), "loads": sorted(pick("load"), key=key),
                  "app": pick("app")[0], "balancer_private_ip": c["balancer"]["private_ip"], "balancer_type": c["balancer"]["type"],
                  "dashboard_password": c["dashboard"]["password"], "schild_version": c["schild_version"]}))
EOF
  chmod 600 "$OUT/build/lab.json"
  # One upload, to load-1, packed: the line of the starting machine may be slow. load-1 hands the load client on
  # to the other load clients over the private network, with the SSH key of the run.
  local ip; ip="$(addr load | cut -d' ' -f1)"
  ssh "${SSH_OPTS[@]}" "root@$ip" 'mkdir -p /opt/mvp39/results && chmod 700 /opt/mvp39'
  tar czf - -C "$OUT/build" loadgen lab.json -C "$OUT" id_ed25519 -C "$HERE" $(cd "$HERE" && ls *.py *.sh) \
    | ssh "${SSH_OPTS[@]}" "root@$ip" 'cd /opt/mvp39 && tar xzf - 2>/dev/null && chmod 600 id_ed25519 lab.json && chmod 755 loadgen chain.sh &&
        for l in $(python3 -c "import json; print(\" \".join(x[\"ip\"] for x in json.load(open(\"lab.json\"))[\"loads\"]))"); do
          scp -q -i id_ed25519 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=known_hosts loadgen root@$l:/usr/local/bin/loadgen.new &&
          ssh -i id_ed25519 -o UserKnownHostsFile=known_hosts root@$l "mv /usr/local/bin/loadgen.new /usr/local/bin/loadgen"
        done'
  echo "run.sh: deployed"
}

one() {
  local name="$1"; shift
  local ip; ip="$(addr load | cut -d' ' -f1)"
  scp -q "${SSH_OPTS[@]}" "$HERE"/*.py "root@$ip:/opt/mvp39/"
  local rc=0
  ssh "${SSH_OPTS[@]}" "root@$ip" "cd /opt/mvp39 && ulimit -n 65536 && python3 -u $name.py $*" 2>&1 | tee "$OUT/results/$name.log" || rc=$?
  scp -q "${SSH_OPTS[@]}" "root@$ip:/opt/mvp39/results/$name*.json" "$OUT/results/" || true
  return "$rc"
}

cmd="${1:-}"; [ -n "$cmd" ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
shift || true
case "$cmd" in
  deploy)  deploy ;;
  all)     deploy; for s in $ORDER; do one "$s" || echo "run.sh: $s ended with an error" >&2; done ;;
  detach)  # the named scenarios in turn on load-1, detached from this machine; `fetch` brings the checks back later
           ip="$(addr load | cut -d' ' -f1)"
           # -n and the subshell: the local ssh holds no input open and has no job of the remote shell to wait for
           scp -q "${SSH_OPTS[@]}" "$HERE"/*.py "$HERE"/chain.sh "root@$ip:/opt/mvp39/"
           ssh -n "${SSH_OPTS[@]}" "root@$ip" "cd /opt/mvp39 && (nohup setsid ./chain.sh $* >/dev/null 2>&1 </dev/null &); echo 'run.sh: started on load-1:' $*" ;;
  fetch)   ip="$(addr load | cut -d' ' -f1)"; mkdir -p "$OUT/results"
           ssh "${SSH_OPTS[@]}" "root@$ip" 'cd /opt/mvp39/results && tar czf - .' | tar xzf - -C "$OUT/results"; cat "$OUT/results/chain.log" ;;
  collect) python3 "$HERE/collect.py" "$OUT/results" "$@" ;;
  c[0-9]*) one "$cmd" "$@" ;;
  learning) one learning "$@" ;;   # status | end: the learning period of the gateways (README, "Blocks that a scenario sets itself")
  *)       echo "run.sh: unknown command $cmd" >&2; exit 2 ;;
esac
