#!/usr/bin/env bash
# Smoke test of the relay's container image, run by image.yml, modelled on the one of the web
# application (HouseCairn/housecairn, .github/scripts/image-smoke.sh).
#
# Usage: .github/scripts/image-smoke.sh <image>
#
# Starts the image with a read-only root file system, no capability, no privilege escalation
# and an empty volume on /data, and no writable /tmp, then checks that it becomes healthy,
# answers GET /v1/info, runs as an unprivileged user, cannot write outside /data, creates a
# space and stores a batch and a blob sent by a small client (the protocol vectors of tests/fixtures),
# runs its retention at start, stops cleanly on SIGTERM, keeps its data across a restart
# without migrating twice, and stops when one of its processes dies.
# Every check prints PASS or FAIL and is added to the job summary.
set -euo pipefail

IMAGE=${1:?usage: image-smoke.sh <image>}
PORT=18080
NAME=relay-smoke
VOLUME=relay-smoke-data
NETWORK=relay-smoke-net
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/null}

summary() { printf '%s\n' "$*" >>"$SUMMARY"; }
pass() { printf 'PASS: %s\n' "$*"; summary "- PASS: $*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  summary "- **FAIL: ${*}**"
  echo "--- last container logs ---" >&2
  docker logs --tail 80 "$NAME" >&2 2>&1 || true
  exit 1
}

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm -f "$VOLUME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

summary "### Smoke test"
docker network create "$NETWORK" >/dev/null
docker volume create "$VOLUME" >/dev/null

start_container() {
  docker run -d --name "$NAME" --network "$NETWORK" \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    -v "$VOLUME:/data" \
    -p "127.0.0.1:$PORT:8000" \
    -e ALLOWED_HOSTS=localhost \
    "$IMAGE" >/dev/null
}

wait_healthy() {
  local started status
  started=$(date +%s)
  for _ in $(seq 1 60); do
    status=$(docker inspect -f '{{.State.Health.Status}}' "$NAME")
    if [ "$status" = healthy ]; then
      pass "healthcheck is healthy after $(($(date +%s) - started)) s ($1)"
      return 0
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
      fail "container stopped before becoming healthy ($1)"
    fi
    sleep 2
  done
  fail "container not healthy after 120 s ($1)"
}

in_container() { docker exec "$NAME" "$@"; }

# The client runs in a container of the same image (it has PyNaCl), on the same network, with
# the client script and the vectors mounted read-only.
client() {
  docker run --rm --network "$NETWORK" --read-only --cap-drop ALL \
    --security-opt no-new-privileges \
    -v "$ROOT/.github/scripts/image_client.py:/smoke/image_client.py:ro" \
    -v "$ROOT/tests/fixtures:/smoke/fixtures:ro" \
    --entrypoint python "$IMAGE" /smoke/image_client.py "http://$NAME:8000" /smoke/fixtures "$1"
}

# --- First start, on an empty volume --------------------------------------------------
start_container
wait_healthy "first start, empty volume"

[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$NAME")" = true ] \
  || fail "root file system is not read-only"
pass "started with --read-only --cap-drop ALL --security-opt no-new-privileges, no tmpfs"

headers=$(mktemp)
body=$(mktemp)
code=$(curl -4 -sS -o "$body" -D "$headers" -w '%{http_code}' "http://localhost:$PORT/v1/info")
[ "$code" = 200 ] || fail "GET /v1/info answered $code"
grep -qi '^hc-protocol: 1' "$headers" || fail "GET /v1/info has no HC-Protocol: 1 header"
jq -e '.protocols == [1] and .entitlement_required == false' "$body" >/dev/null \
  || fail "GET /v1/info answered $(cat "$body")"
pass "GET /v1/info answers 200, HC-Protocol: 1, protocols [1], no entitlement required"

uid=$(in_container id -u)
[ "$uid" != 0 ] || fail "the relay runs as root"
[ "$uid" = 10001 ] || fail "unexpected user id $uid"
pass "id -u is $uid (not root)"
owner=$(in_container stat -c '%u:%g' /proc/1)
[ "$owner" = "10001:10001" ] || fail "process 1 runs as $owner"
pass "process 1 runs as $owner"

for path in /app/probe /etc/probe /probe /tmp/probe /var/tmp/probe; do
  if in_container sh -c "touch $path" 2>/dev/null; then
    fail "writing $path succeeded outside /data"
  fi
done
pass "writing to /app, /etc, /, /tmp and /var/tmp is refused"
in_container sh -c 'touch /data/probe && rm /data/probe' || fail "/data is not writable"
pass "/data is writable"

client first || fail "the client could not create a space and store a batch"
pass "client: space created, member added, batch vector stored and pulled back at position 1, blob vector stored and read back"

in_container test -f /data/relay.sqlite3 || fail "no SQLite database in /data"
files=$(in_container sh -c 'ls /data/files | wc -l')
[ "$files" = 1 ] || fail "$files files in /data/files, expected the one blob"
db_mode=$(in_container stat -c '%a %u:%g' /data/relay.sqlite3)
[ "$db_mode" = "600 10001:10001" ] || fail "database file is $db_mode, expected 600 10001:10001"
pass "database /data/relay.sqlite3 (mode 600, owned by 10001) and the blob in /data/files"

changes=$(docker diff "$NAME")
[ -z "$changes" ] || fail "files changed outside /data: $changes"
pass "docker diff is empty: nothing written outside the /data volume"

logs=$(docker logs "$NAME" 2>&1)
grep -q '^Dropped 0 snapshots, 0 batches' <<<"$logs" || fail "the retention did not run at start"
pass "retention loop ran prune_relay at start"
if grep -qiE 'bearer|authorization|sign_seed' <<<"$logs"; then
  fail "the log holds a token or a header"
fi
pass "no token or authorization header in the log"

# --- Clean stop on SIGTERM -------------------------------------------------------------
stop_started=$(date +%s)
docker stop -t 30 "$NAME" >/dev/null
stop_seconds=$(($(date +%s) - stop_started))
exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
[ "$exit_code" = 0 ] || fail "exit code $exit_code after docker stop"
logs=$(docker logs "$NAME" 2>&1)
grep -q 'received SIGTERM, stopping' <<<"$logs" || fail "SIGTERM was not handled"
[ "$stop_seconds" -lt 25 ] || fail "docker stop took $stop_seconds s"
pass "docker stop: SIGTERM handled, exit code 0 in ${stop_seconds} s"

# --- Restart on the same volume ----------------------------------------------------------
logs_before=$(docker logs "$NAME" 2>&1 | wc -l)
docker start "$NAME" >/dev/null
wait_healthy "restart, same volume"
logs=$(docker logs "$NAME" 2>&1)
new_logs=$(tail -n +"$((logs_before + 1))" <<<"$logs")
grep -q 'No migrations to apply' <<<"$new_logs" || fail "migrations were not idempotent on restart"
pass "migrations on restart: No migrations to apply"
client again || fail "the batch stored before the restart is missing"
pass "client after the restart: the batch is still at position 1, the blob is still there"

# --- A process that dies stops the container ---------------------------------------------
in_container python -c '
import os, signal
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        ppid = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1]
        cmdline = open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        continue
    if ppid == "1" and b"prune-loop" in cmdline:
        os.kill(int(pid), signal.SIGKILL)
        print("killed the retention loop", pid)
'
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || break
  sleep 1
done
[ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = false ] \
  || fail "the container kept running after its retention loop died"
exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
[ "$exit_code" != 0 ] || fail "the container exited with 0 after its retention loop died"
pass "retention loop killed: the container stopped with exit code $exit_code"

echo "All smoke checks passed."
