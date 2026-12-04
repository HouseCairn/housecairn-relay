#!/usr/bin/env bash
# A real UnifiedPush wake-up of the relay's image, through a ntfy server in a container, run
# by image.yml after the smoke test. Nothing is faked: the relay resolves the name of the ntfy
# container, connects to its private address on the Docker network over HTTP (the test mode,
# housecairn_relay/testmode.py), and a subscriber of the topic receives the Web Push message.
#
# Usage: NTFY_IMAGE=<ntfy image pinned by digest> .github/scripts/image-unifiedpush.sh <image>
#
# Checks, each printed PASS or FAIL and added to the job summary:
# - the relay refuses to start with RELAY_TEST_PUSH_ORIGINS and without RELAY_TEST_MODE, and
#   with the test mode and a production setting; `check --deploy` fails in test mode;
# - started in test mode, it logs the warning, refuses the origins not listed (another port,
#   HTTPS, another container, the ntfy server by its address), and wakes a device through
#   ntfy: the subscriber receives 103 bytes that the phone's keys open to nothing
#   (unifiedpush_client.py);
# - its log names neither the endpoint nor the topic.
set -euo pipefail

IMAGE=${1:?usage: image-unifiedpush.sh <image>}
NTFY_IMAGE=${NTFY_IMAGE:?NTFY_IMAGE is the ntfy image, pinned by digest}
NETWORK=relay-up-net
RELAY=relay-up
NTFY=ntfy
VOLUME=relay-up-data
ORIGIN="http://$NTFY:80"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KEYS=""
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/null}

summary() { printf '%s\n' "$*" >>"$SUMMARY"; }
pass() { printf 'PASS: %s\n' "$*"; summary "- PASS: $*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  summary "- **FAIL: ${*}**"
  for name in "$RELAY" "$NTFY"; do
    echo "--- last logs of $name ---" >&2
    docker logs --tail 80 "$name" >&2 2>&1 || true
  done
  exit 1
}

cleanup() {
  docker rm -f "$RELAY" "$NTFY" >/dev/null 2>&1 || true
  docker volume rm -f "$VOLUME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [ -n "$KEYS" ]; then rm -rf "$KEYS"; fi
}
trap cleanup EXIT
cleanup
KEYS=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/relay-up.XXXXXX")

summary "### UnifiedPush through ntfy (test mode)"
docker network create "$NETWORK" >/dev/null
docker volume create "$VOLUME" >/dev/null

# --- Refusals at start --------------------------------------------------------------------
refused_start() {
  local what=$1 expected=$2 out
  shift 2
  if out=$(docker run --rm --network none "$@" "$IMAGE" 2>&1); then
    fail "the relay started $what"
  fi
  grep -qF "$expected" <<<"$out" || fail "no refusal for $what: $out"
  pass "refused at start $what: $expected"
}
refused_start "with RELAY_TEST_PUSH_ORIGINS and without RELAY_TEST_MODE" \
  "housecairn-relay: refused to start: RELAY_TEST_PUSH_ORIGINS is set without RELAY_TEST_MODE=true" \
  -e "RELAY_TEST_PUSH_ORIGINS=$ORIGIN"
refused_start "in test mode behind a reverse proxy (RELAY_PROXIES)" \
  "housecairn-relay: refused to start: RELAY_TEST_MODE=true with settings of a relay in production (RELAY_PROXIES)" \
  -e RELAY_TEST_MODE=true -e "RELAY_TEST_PUSH_ORIGINS=$ORIGIN" -e RELAY_PROXIES=1
if out=$(docker run --rm --network none -e RELAY_TEST_MODE=true -e "RELAY_TEST_PUSH_ORIGINS=$ORIGIN" \
  "$IMAGE" manage check --deploy 2>&1); then
  fail "check --deploy passed in test mode"
fi
grep -qF "housecairn_relay.E001" <<<"$out" || fail "check --deploy failed without E001: $out"
pass "check --deploy fails in test mode (housecairn_relay.E001)"

# --- The relay and ntfy on one network ----------------------------------------------------
docker run --rm --network none "$IMAGE" manage vapid_key >"$KEYS/vapid.pem" 2>/dev/null
chmod 444 "$KEYS/vapid.pem" # read by the relay's user, 10001
docker run -d --name "$NTFY" --network "$NETWORK" "$NTFY_IMAGE" \
  serve --base-url "http://$NTFY" >/dev/null
docker run -d --name "$RELAY" --network "$NETWORK" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$VOLUME:/data" \
  -v "$KEYS/vapid.pem:/run/secrets/vapid.pem:ro" \
  -e ALLOWED_HOSTS=localhost \
  -e RELAY_VAPID_KEY_FILE=/run/secrets/vapid.pem \
  -e RELAY_TEST_MODE=true \
  -e "RELAY_TEST_PUSH_ORIGINS=$ORIGIN" \
  "$IMAGE" >/dev/null

for _ in $(seq 1 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$RELAY")
  [ "$status" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$RELAY")" = true ] \
    || fail "the relay stopped before becoming healthy in test mode"
  sleep 2
done
[ "$status" = healthy ] || fail "the relay is not healthy after 120 s in test mode"
pass "relay started in test mode (RELAY_TEST_PUSH_ORIGINS=$ORIGIN), healthy"
grep -qF "TEST MODE: UnifiedPush endpoints of $ORIGIN are reached over HTTP" \
  <<<"$(docker logs "$RELAY" 2>&1)" || fail "no warning of the test mode in the log"
pass "the log warns of the test mode at start"

# --- The wake-up --------------------------------------------------------------------------
out=$(docker run --rm --network "$NETWORK" --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$ROOT/.github/scripts/image_client.py:/smoke/image_client.py:ro" \
  -v "$ROOT/.github/scripts/unifiedpush_client.py:/smoke/unifiedpush_client.py:ro" \
  -v "$ROOT/tests/fixtures:/smoke/fixtures:ro" \
  --entrypoint python "$IMAGE" /smoke/unifiedpush_client.py \
  "http://$RELAY:8000" "$ORIGIN" /smoke/fixtures 2>&1) || {
  printf '%s\n' "$out" >&2
  fail "the UnifiedPush client failed"
}
printf '%s\n' "$out"
grep -q '^ok: the phone.s keys open it' <<<"$out" || fail "no wake-up opened by the phone"
pass "origins not listed refused with 400: another port, HTTPS, another container, the ntfy address"
pass "wake-up through ntfy: the subscriber received 103 bytes, opened by the phone's keys to nothing"

topic=$(sed -n 's/^topic: //p' <<<"$out")
[ -n "$topic" ] || fail "the client gave no topic"
if grep -qF "$topic" <<<"$(docker logs "$RELAY" 2>&1)"; then
  fail "the relay's log names the endpoint"
fi
pass "the relay's log never names the endpoint or its topic"

echo "All UnifiedPush checks passed."
