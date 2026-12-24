#!/usr/bin/env bash
# End-to-end smoke test using the real entry points: migrates an empty
# database, starts the API and the gateway, enrols an agent, and walks one
# device through an AI isolation and a manager-approved wipe.
#
# Needs: DATABASE_URL (privileged, pointing at an EMPTY database), jq, curl.
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point at an empty database}"
cd "$(dirname "$0")/.."
work=$(mktemp -d)
api_port=${SMOKE_API_PORT:-18080}
gw_port=${SMOKE_GATEWAY_PORT:-18443}
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
fail() { echo "SMOKE FAILED: $*" >&2; echo "--- api log" >&2; tail -20 "$work/api.log" >&2 || true; exit 1; }
expect() { [ "$2" = "$3" ] || fail "$1: expected '$3', got '$2'"; echo "ok   $1"; }

(cd packages/db && node --experimental-strip-types src/bootstrap.ts) > "$work/boot.json"
clinic=$(jq -r .clinicId "$work/boot.json")
ai=$(jq -r .aiOperatorToken "$work/boot.json")
tech=$(jq -r .technicianToken "$work/boot.json")
mgr=$(jq -r .managerToken "$work/boot.json")

go build -o "$work/gateway" ./services/gateway/cmd/gateway
go build -o "$work/agent" ./agent/cmd/cyreva-agent
PORT=$api_port node --experimental-strip-types services/api/src/server.ts > "$work/api.log" 2>&1 & pids+=($!)
GATEWAY_ADDR=127.0.0.1:$gw_port "$work/gateway" > "$work/gateway.log" 2>&1 & pids+=($!)

api=http://127.0.0.1:$api_port
for _ in $(seq 1 50); do
  curl -fsS "$api/healthz?probe=1" >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:$gw_port/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "$api/healthz" >/dev/null || fail "API did not start"

call() { # token method path [json]
  curl -sS -X "$2" -H "authorization: Bearer $1" -H 'content-type: application/json' "$api/v1/clinics/$clinic$3" ${4:+-d "$4"}
}
agent() { "$work/agent" -gateway "http://127.0.0.1:$gw_port" -identity "$work/identity.json" -once "$@" 2>&1; }

expect "unauthenticated request is refused" \
  "$(curl -s -o /dev/null -w '%{http_code}' "$api/v1/clinics/$clinic/devices")" 401

token=$(call "$mgr" POST /enrolment-tokens | jq -r .token)
agent -enrol-token "$token" > "$work/a1.log" || fail "agent enrolment: $(cat "$work/a1.log")"
device=$(jq -r .device_id "$work/identity.json")
expect "device appears with inventory" \
  "$(call "$mgr" GET /devices | jq -r '.devices[0].facts["os.platform"]')" "$(go env GOOS)"

expect "AI isolation without autonomy stays in shadow" \
  "$(call "$ai" POST /actions "{\"action\":\"device.isolate\",\"targetId\":\"$device\"}" | jq -r .outcome)" shadow
call "$tech" PUT /autonomy/device.isolate '{"granted":true}' >/dev/null
expect "AI isolation with autonomy executes" \
  "$(call "$ai" POST /actions "{\"action\":\"device.isolate\",\"targetId\":\"$device\"}" | jq -r .outcome)" execute

wipe=$(call "$ai" POST /actions "{\"action\":\"device.wipe\",\"targetId\":\"$device\"}")
expect "AI wipe waits for approval" "$(jq -r .status <<<"$wipe")" pending_approval
wipe_id=$(jq -r .id <<<"$wipe")
approval="{\"action\":\"device.wipe\",\"targetId\":\"$device\",\"params\":{}}"
expect "AI cannot approve its own wipe" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $ai" -H 'content-type: application/json' "$api/v1/clinics/$clinic/actions/$wipe_id/approve" -d "$approval")" 403

sleep 6 # default minimum check-in interval is 5 seconds
agent > "$work/a2.log" || fail "check-in: $(cat "$work/a2.log")"
grep -q "device.isolate" "$work/a2.log" || fail "isolate command did not reach the agent"
grep -q "device.wipe" "$work/a2.log" && fail "unapproved wipe reached the agent"
echo "ok   isolate reached the agent; unapproved wipe did not"

expect "manager approves the wipe" \
  "$(call "$mgr" POST "/actions/$wipe_id/approve" "$approval" | jq -r .status)" dispatched
sleep 6
agent > "$work/a3.log" || fail "check-in: $(cat "$work/a3.log")"
grep -q "device.wipe" "$work/a3.log" || fail "approved wipe did not reach the agent"
echo "ok   approved wipe reached the agent"
echo "smoke test passed"
