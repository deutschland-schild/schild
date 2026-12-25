#!/usr/bin/env bash
# Cluster on cloud servers (MVP-39): builds, shows and removes the lab in a Hetzner Cloud project. TEST ONLY.
#
#   run.sh up        create what is missing and set up the cluster; a second call changes nothing
#   run.sh info      print the facts of the cluster
#   run.sh test      run the smoke checks of the setup (the measurement scenarios are not part of this script yet)
#   run.sh delete    remove every resource of the run and check that none is left
#   run.sh run       up, test, delete; with --keep the cluster stays up
#
# The only input is the API token of the project: HCLOUD_TOKEN, or it is asked for. Everything else has a
# default in vars.yml. Never part of `mise run test` or of a CI workflow.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
RUN_ID="${SCHILD_LAB_RUN:-lab}"
OUT="${SCHILD_LAB_OUT:-$HERE/out/$RUN_ID}"
VENV="$HERE/.venv"

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

cmd="${1:-}"; [ -n "$cmd" ] || usage; shift || true
keep=0
for a in "$@"; do
  case "$a" in
    --keep) keep=1 ;;
    *) echo "run.sh: unknown argument $a" >&2; usage ;;
  esac
done
case "$cmd" in up|info|test|delete|run) ;; *) usage ;; esac
case "$RUN_ID" in *[!a-z0-9-]*|"") echo "run.sh: SCHILD_LAB_RUN takes lowercase letters, digits and -" >&2; exit 2 ;; esac

# The token: from the environment, or asked for without echo. It is exported to the Ansible process and
# written nowhere.
if [ -z "${HCLOUD_TOKEN:-}" ]; then
  [ -t 0 ] || { echo "run.sh: HCLOUD_TOKEN is not set and there is no terminal to ask on" >&2; exit 2; }
  read -r -s -p "Hetzner Cloud API token (read and write) of the lab project: " HCLOUD_TOKEN; echo
fi
[ -n "$HCLOUD_TOKEN" ] || { echo "run.sh: the token is empty" >&2; exit 2; }
export HCLOUD_TOKEN

# Ansible in a directory of its own, at pinned versions.
if [ ! -x "$VENV/bin/ansible-playbook" ] || ! cmp -s "$HERE/requirements.txt" "$VENV/.requirements" \
   || ! cmp -s "$HERE/requirements.yml" "$VENV/.collections"; then
  echo "run.sh: installing Ansible into $VENV"
  python3 -m venv "$VENV"
  "$VENV/bin/pip" -q install --upgrade pip
  "$VENV/bin/pip" -q install -r "$HERE/requirements.txt"
  ANSIBLE_COLLECTIONS_PATH="$HERE/.collections" "$VENV/bin/ansible-galaxy" collection install -r "$HERE/requirements.yml" \
    -p "$HERE/.collections" --force >/dev/null
  cp "$HERE/requirements.txt" "$VENV/.requirements"
  cp "$HERE/requirements.yml" "$VENV/.collections"
fi

umask 077
mkdir -p "$OUT/build"
chmod 700 "$OUT"

# The SSH key of the run: made for the run, removed with it.
[ -f "$OUT/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C "schild-lab-$RUN_ID" -f "$OUT/id_ed25519"

# What the servers get that no package brings: the load client and the ACME test server, built here for linux/amd64.
build() {
  local arch="${SCHILD_LAB_ARCH:-amd64}" pebble="v2.8.0"
  if [ ! -x "$OUT/build/loadgen" ]; then
    echo "run.sh: building loadgen (linux/$arch)"
    (cd "$REPO/tests/testlab/measure/group-lab/loadgen" && GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=mod \
      go build -trimpath -o "$OUT/build/loadgen" ./main.go)
  fi
  if [ ! -x "$OUT/build/pebble" ]; then
    echo "run.sh: building pebble $pebble (linux/$arch)"
    local gp="$OUT/build/gopath"
    GOPATH="$gp" GOFLAGS=-modcacherw GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOWORK=off \
      go install "github.com/letsencrypt/pebble/v2/cmd/pebble@$pebble"
    local bin="$gp/bin/linux_$arch/pebble"; [ -x "$bin" ] || bin="$gp/bin/pebble"
    local certs="$gp/pkg/mod/github.com/letsencrypt/pebble/v2@$pebble/test/certs"
    install -m 0755 "$bin" "$OUT/build/pebble"
    install -m 0644 "$certs/pebble.minica.pem" "$OUT/build/pebble.minica.pem"
    install -m 0644 "$certs/localhost/cert.pem" "$OUT/build/pebble-cert.pem"
    install -m 0600 "$certs/localhost/key.pem" "$OUT/build/pebble-key.pem"   # TEST ONLY key of the pebble sources
    rm -rf "$gp"
  fi
}

export ANSIBLE_CONFIG="$HERE/ansible.cfg"
export ANSIBLE_COLLECTIONS_PATH="$HERE/.collections"
export ANSIBLE_ROLES_PATH="$HERE/roles"
export ANSIBLE_PRIVATE_KEY_FILE="$OUT/id_ed25519"
export ANSIBLE_SSH_ARGS="-o ControlMaster=auto -o ControlPersist=120s -o IdentitiesOnly=yes -o UserKnownHostsFile=$OUT/known_hosts -o StrictHostKeyChecking=accept-new"
export ANSIBLE_SSH_CONTROL_PATH_DIR="${TMPDIR:-/tmp}/schild-lab-$RUN_ID"
export ANSIBLE_LOG_PATH="$OUT/ansible.log"

play() {
  "$VENV/bin/ansible-playbook" -i "$HERE/inventory.yml" -e "@$HERE/vars.yml" -e "lab_run=$RUN_ID" -e "lab_out=$OUT" \
    -e "lab_repo=$REPO" "$HERE/playbooks/$1.yml"
}

info() { play info >/dev/null && cat "$OUT/cluster.md"; }

case "$cmd" in
  up)     build; play up; info ;;
  info)   info ;;
  test)   play smoke ;;
  delete) play delete; rm -rf "$OUT" ;;
  run)
    build
    rc=0
    { play up && info && play smoke; } || rc=$?
    if [ "$keep" = 1 ]; then
      echo "run.sh: --keep: the cluster stays up. Remove it with: $0 delete"
    else
      play delete && rm -rf "$OUT" && echo "run.sh: everything of the run is removed" || { echo "run.sh: DELETE FAILED, resources may be left" >&2; rc=1; }
    fi
    exit "$rc" ;;
esac
