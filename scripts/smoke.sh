#!/usr/bin/env bash
# End-to-end smoke test using the real entry points: migrates an empty
# database, starts the API and the gateway, enrols an agent, and walks one
# device through a technician's isolation and a manager-approved wipe, up to
# the agent's reported results and the command.delivered audit entries. The
# agent runs in observe mode (its default): nothing on this machine is changed.
# The AI operator's token is shown to reach nothing until a technician
# switches the operator on for the clinic, and to be refused an action that
# is not an alert's own (ADR 0011).
# Then the agent opens a support ticket through the gateway; the AI operator
# (services/operator, as its own process, with the FAKE model: no model
# provider is contacted) hands it to a person with internal notes; a
# technician answers, and the manager sees the answer but no internal note.
# Then one pass of the connector over an account command. No clinic is
# connected to Microsoft 365 here, so the connector has nothing to call and
# makes no network request.
# It ends with the decoys: a second device runs the agent as a service does,
# one of its decoy files is overwritten, and the alert, the isolate requested
# by detection:decoy, its delivery and the simulated result are followed
# through the API, and then a release by a technician after which the next
# touched decoy is a new alert with its own isolate; a fourth device's decoy is touched 35 times and then
# overwritten, and the overwrite is still answered; then, with the kill switch
# on, a third device's alert leads to no isolate.
#
# The manager portal (apps/portal) is built and started beside the API, and
# shown to serve its page under its Content-Security-Policy, to pass a
# manager's token on to GET /v1/me, to refuse a route that is not a
# manager's, and to carry a manager's refusal of a waiting request.
#
# Needs: DATABASE_URL (privileged, pointing at an EMPTY database), jq, curl,
# psql. Ports: SMOKE_API_PORT (default 18080), SMOKE_GATEWAY_PORT (18443),
# SMOKE_PORTAL_PORT (18081).
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point at an empty database}"
cd "$(dirname "$0")/.."
work=$(mktemp -d)
api_port=${SMOKE_API_PORT:-18080}
gw_port=${SMOKE_GATEWAY_PORT:-18443}
portal_port=${SMOKE_PORTAL_PORT:-18081}
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
fail() {
  echo "SMOKE FAILED: $*" >&2
  for l in api gateway portal operator connector b c d; do echo "--- $l log" >&2; tail -20 "$work/$l.log" >&2 || true; done
  exit 1
}
expect() { [ "$2" = "$3" ] || fail "$1: expected '$3', got '$2'"; echo "ok   $1"; }

(cd packages/db && node --experimental-strip-types src/bootstrap.ts) > "$work/boot.json"
clinic=$(jq -r .clinicId "$work/boot.json")
ai=$(jq -r .aiOperatorToken "$work/boot.json")
tech=$(jq -r .technicianToken "$work/boot.json")
mgr=$(jq -r .managerToken "$work/boot.json")

go build -o "$work/gateway" ./services/gateway/cmd/gateway
go build -o "$work/agent" ./agent/cmd/cyreva-agent
# The services refuse a privileged database role unless told it is a
# developer machine; this test runs them as whatever DATABASE_URL names.
export CYREVA_ALLOW_PRIVILEGED_DB=1
PORT=$api_port node --experimental-strip-types services/api/src/server.ts > "$work/api.log" 2>&1 & pids+=($!)
GATEWAY_ADDR=127.0.0.1:$gw_port "$work/gateway" > "$work/gateway.log" 2>&1 & pids+=($!)
# The manager portal: its client is compiled, then its server is started
# against the API above. It holds no secret and no database connection.
pnpm --filter @cyreva/portal build > "$work/portal-build.log" 2>&1 || fail "portal build: $(cat "$work/portal-build.log")"
PORTAL_PORT=$portal_port PORTAL_API_URL=http://127.0.0.1:$api_port node --experimental-strip-types apps/portal/src/server/main.ts > "$work/portal.log" 2>&1 & pids+=($!)

api=http://127.0.0.1:$api_port
for _ in $(seq 1 50); do
  curl -fsS "$api/healthz?probe=1" >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:$gw_port/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "$api/healthz" >/dev/null || fail "API did not start"
curl -fsS "http://127.0.0.1:$gw_port/healthz" >/dev/null || fail "gateway did not start"
portal=http://127.0.0.1:$portal_port
for _ in $(seq 1 50); do
  curl -fsS -o /dev/null "$portal/" 2>/dev/null && break
  sleep 0.2
done
curl -fsS -o /dev/null "$portal/" || fail "portal did not start"

call() { # token method path [json]
  curl -sS -X "$2" -H "authorization: Bearer $1" -H 'content-type: application/json' "$api/v1/clinics/$clinic$3" ${4:+-d "$4"}
}
sql() { psql "$DATABASE_URL" -X -q -v ON_ERROR_STOP=1 -At -c "$1"; }
agent() { "$work/agent" -gateway "http://127.0.0.1:$gw_port" -identity "$work/identity.json" -once "$@" 2>&1; }

expect "unauthenticated request is refused" \
  "$(curl -s -o /dev/null -w '%{http_code}' "$api/v1/clinics/$clinic/devices")" 401

# The manager portal, by its real entry point.
curl -sS -D "$work/portal.headers" -o "$work/portal.html" "$portal/"
grep -qi "^content-security-policy: default-src 'none'; script-src 'self';.*frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'" "$work/portal.headers" \
  || fail "the portal's page has no Content-Security-Policy: $(cat "$work/portal.headers")"
grep -qi '^set-cookie:' "$work/portal.headers" && fail "the portal set a cookie"
grep -q '<script type="module" src="/client/main.js">' "$work/portal.html" || fail "the portal's page does not load its client"
echo "ok   the portal serves its page under its Content-Security-Policy, with no cookie"
expect "the portal serves the built client" "$(curl -s -o /dev/null -w '%{http_code}' "$portal/client/main.js")" 200
expect "the portal passes a manager's token on: GET /v1/me names the clinic" \
  "$(curl -sS -H "authorization: Bearer $mgr" "$portal/v1/me" | jq -r '.kind + " " + .clinicId + " " + .clinic.name.text')" "manager $clinic $(sql "select name from clinics where id = '$clinic'")"
expect "the portal does not pass on a route that is not a manager's screen (enrolment tokens)" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $mgr" -H 'content-type: application/json' "$portal/v1/clinics/$clinic/enrolment-tokens")" 404
expect "the portal answers 401 itself when there is no token" \
  "$(curl -s -o /dev/null -w '%{http_code}' "$portal/v1/clinics/$clinic/devices")" 401
expect "the portal refuses a write that names another origin" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "authorization: Bearer $mgr" -H 'content-type: application/json' -H 'origin: http://evil.example' "$portal/v1/clinics/$clinic/ai-kill-switch" -d '{"on":true}')" 403
expect "the portal reads the kill switch for the manager" \
  "$(curl -sS -H "authorization: Bearer $mgr" "$portal/v1/clinics/$clinic/ai-kill-switch" | jq -c .)" '{"on":false,"platformOn":false}'

token=$(call "$mgr" POST /enrolment-tokens | jq -r .token)
agent -enrol-token "$token" > "$work/a1.log" || fail "agent enrolment: $(cat "$work/a1.log")"
device=$(jq -r .device_id "$work/identity.json")
expect "device appears with inventory" \
  "$(call "$mgr" GET /devices | jq -r '.devices[0].facts["os.platform"].text')" "$(go env GOOS)"

# The AI operator is off for a clinic until a technician switches it on: its
# token reads nothing there. Once on, the only action it may request is the
# one an open alert allows, for that alert's own device or account.
status() { # token method path [json]
  curl -s -o /dev/null -w '%{http_code}' -X "$2" -H "authorization: Bearer $1" -H 'content-type: application/json' "$api/v1/clinics/$clinic$3" ${4:+-d "$4"}
}
expect "the AI operator is off for a new clinic: its token reads nothing" "$(status "$ai" GET /devices)" 404
expect "a manager cannot switch the AI operator on" "$(status "$mgr" PUT /ai-operator '{"enabled":true}')" 403
expect "a technician switches the AI operator on for the clinic" \
  "$(call "$tech" PUT /ai-operator '{"enabled":true}' | jq -r .enabled)" true
expect "the AI operator's token now reads the clinic" "$(status "$ai" GET /devices)" 200
expect "an isolation by the AI operator's token with no alert behind it is refused" \
  "$(status "$ai" POST /actions "{\"action\":\"device.isolate\",\"targetId\":\"$device\"}")" 403
expect "so is a wipe" "$(status "$ai" POST /actions "{\"action\":\"device.wipe\",\"targetId\":\"$device\"}")" 403
expect "the refusals are in the audit log and no request was made" \
  "$(sql "select (select count(*) from audit_log where clinic_id = '$clinic' and event = 'operator.request_refused') || ' ' || (select count(*) from action_requests where clinic_id = '$clinic')")" "2 0"

# The clinic lets isolation run without a person: this is what detection's
# isolate, further down, runs under.
expect "a technician grants the clinic's autonomy for isolation" \
  "$(status "$tech" PUT /autonomy/device.isolate '{"granted":true}')" 200
isolate=$(call "$tech" POST /actions "{\"action\":\"device.isolate\",\"targetId\":\"$device\"}")
expect "a technician's isolation executes" "$(jq -r .outcome <<<"$isolate")" execute
isolate_id=$(jq -r .id <<<"$isolate")

wipe=$(call "$tech" POST /actions "{\"action\":\"device.wipe\",\"targetId\":\"$device\"}")
expect "a wipe waits for the manager's approval" "$(jq -r .status <<<"$wipe")" pending_approval
wipe_id=$(jq -r .id <<<"$wipe")
approval="{\"action\":\"device.wipe\",\"targetId\":\"$device\",\"params\":{}}"
expect "the AI operator cannot approve a wipe" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $ai" -H 'content-type: application/json' "$api/v1/clinics/$clinic/actions/$wipe_id/approve" -d "$approval")" 403

# A second wipe is refused by the manager, through the portal: it is closed
# as declined, names its target, and no command is ever made for it.
wipe2_id=$(call "$tech" POST /actions "{\"action\":\"device.wipe\",\"targetId\":\"$device\",\"params\":{\"reason\":\"smoke\"}}" | jq -r .id)
expect "the manager's list of waiting requests names the target (through the portal)" \
  "$(curl -sS -H "authorization: Bearer $mgr" "$portal/v1/clinics/$clinic/actions?status=pending_approval" | jq -r "[.actions[] | select(.id == \"$wipe2_id\") | .target.kind + \" \" + (.target.name.untrusted | tostring)] | join(\",\")")" "device true"
expect "a refusal that does not echo the stored request is not accepted" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $mgr" -H 'content-type: application/json' "$portal/v1/clinics/$clinic/actions/$wipe2_id/decline" -d "$approval")" 409
expect "the manager refuses the second wipe through the portal" \
  "$(curl -sS -X POST -H "authorization: Bearer $mgr" -H 'content-type: application/json' "$portal/v1/clinics/$clinic/actions/$wipe2_id/decline" -d "{\"action\":\"device.wipe\",\"targetId\":\"$device\",\"params\":{\"reason\":\"smoke\"}}" | jq -r .status)" declined
expect "a declined request cannot be approved, and has no command" \
  "$(status "$mgr" POST "/actions/$wipe2_id/approve" "{\"action\":\"device.wipe\",\"targetId\":\"$device\",\"params\":{\"reason\":\"smoke\"}}") $(sql "select count(*) from commands where action_request_id = '$wipe2_id'")" "409 0"

sleep 6 # default minimum check-in interval is 5 seconds
agent > "$work/a2.log" || fail "check-in: $(cat "$work/a2.log")"
grep -q "device.isolate" "$work/a2.log" || fail "isolate command did not reach the agent"
grep -q "OBSERVE MODE" "$work/a2.log" || fail "agent did not announce observe mode: $(cat "$work/a2.log")"
grep -q "device.wipe" "$work/a2.log" && fail "unapproved wipe reached the agent"
echo "ok   isolate reached the agent; unapproved wipe did not"

expect "manager approves the wipe" \
  "$(call "$mgr" POST "/actions/$wipe_id/approve" "$approval" | jq -r .status)" dispatched
sleep 6
agent > "$work/a3.log" || fail "check-in: $(cat "$work/a3.log")"
grep -q "device.wipe" "$work/a3.log" || fail "approved wipe did not reach the agent"
grep -q "device.isolate" "$work/a3.log" && fail "isolate was reported as new a second time"
echo "ok   approved wipe reached the agent"

# Each run is a separate process: results come from the inbox file, and a
# result acknowledges its command.
expect "isolate is delivered once its result arrives; wipe is still only sent" \
  "$(sql "select string_agg(action || '=' || status, ' ' order by action) from commands where target_id = '$device'")" \
  "device.isolate=delivered device.wipe=sent"
sleep 6
agent > "$work/a4.log" || fail "check-in: $(cat "$work/a4.log")"
grep -q "0 new command" "$work/a4.log" || fail "final check-in reported new commands: $(cat "$work/a4.log")"
expect "both commands are delivered" \
  "$(sql "select string_agg(action || '=' || status, ' ' order by action) from commands where target_id = '$device' and delivered_at is not null")" \
  "device.isolate=delivered device.wipe=delivered"
expect "each delivery is in the audit log" \
  "$(sql "select string_agg(detail->>'action', ' ' order by detail->>'action') from audit_log where clinic_id = '$clinic' and event = 'command.delivered' and detail->>'device_id' = '$device'")" \
  "device.isolate device.wipe"

# What the device reported, as the platform shows it.
result() { # action-request-id field
  call "$mgr" GET /actions | jq -r --arg id "$1" --arg f "$2" '.actions[] | select(.id == $id) | .[$f]'
}
# The device's own words about a result come marked as untrusted text.
result_text() { # action-request-id
  call "$mgr" GET /actions | jq -r --arg id "$1" '.actions[] | select(.id == $id) | .resultDetail | select(.untrusted == true) | .text'
}
expect "isolate in observe mode ends simulated" "$(result "$isolate_id" resultStatus)" simulated
expect "isolate result says nothing was changed" "$(result_text "$isolate_id")" "observe mode: nothing was changed"
expect "wipe is refused by the agent" "$(result "$wipe_id" resultStatus)" refused
expect "wipe refusal says why" "$(result_text "$wipe_id")" "not supported by this agent version"
expect "the list said so beforehand: a wipe goes to the agent, which does not carry one out in this version" \
  "$(call "$mgr" GET "/actions?status=decided" | jq -r --arg id "$wipe_id" '.actions[] | select(.id == $id) | [.decision, .executor, (.executable | tostring), (.supported | tostring)] | join(" ")')" \
  "approved agent true false"

# An action nothing can carry out. A report to the regulator still waits for
# the manager; the approval is recorded, and no command is queued for a
# "device" that is the clinic: the request is approved_not_run, not dispatched.
notify=$(call "$tech" POST /actions "{\"action\":\"breach.notify_regulator\",\"targetId\":\"$clinic\"}")
expect "a report to the regulator waits for the manager and is marked as having no executor" \
  "$(jq -r '.status + " " + (.executable | tostring)' <<<"$notify")" "pending_approval false"
notify_id=$(jq -r .id <<<"$notify")
expect "the manager's approval of it is recorded, and nothing is sent anywhere" \
  "$(curl -sS -X POST -H "authorization: Bearer $mgr" -H 'content-type: application/json' "$portal/v1/clinics/$clinic/actions/$notify_id/approve" -d "{\"action\":\"breach.notify_regulator\",\"targetId\":\"$clinic\",\"params\":{}}" | jq -r '.status + " " + (.executable | tostring)') $(sql "select (select count(*) from action_approvals where action_request_id = '$notify_id') || ' ' || (select count(*) from commands where action_request_id = '$notify_id')")" \
  "approved_not_run false 1 0"

# A support ticket, opened on the clinic computer with the device's key. Both
# texts go in on standard input, so they are not in the process list.
ticket_text="The label printer stopped. SMOKE-PATIENT-TEXT"
requests_before=$(sql "select count(*) from action_requests where clinic_id = '$clinic'")
printf 'Label printer will not print\n%s\n' "$ticket_text" \
  | "$work/agent" ticket -gateway "http://127.0.0.1:$gw_port" -identity "$work/identity.json" -subject - -details - > "$work/t1.log" 2>&1 \
  || fail "agent could not open a ticket: $(cat "$work/t1.log")"
expect "agent reports the ticket number and none of its text" "$(cat "$work/t1.log")" "ticket #1 opened"
ticket=$(call "$ai" GET "/tickets?status=open" | jq -r '.tickets[0].id')
opened=$(call "$ai" GET "/tickets/$ticket")
expect "ticket is linked to the device and came through the agent" \
  "$(jq -r '[.ticket.number, .ticket.openedVia, .ticket.deviceId, .ticket.status] | join(" ")' <<<"$opened")" "1 agent $device open"
expect "the AI operator gets the text marked untrusted" \
  "$(jq -c '[.ticket.subject.untrusted, .messages[0].body.untrusted, .messages[0].authorKind]' <<<"$opened")" '[true,true,"staff"]'
expect "the text arrived as typed" "$(jq -r '.messages[0].body.text' <<<"$opened")" "$ticket_text"
expect "the AI operator's token cannot write to a ticket it has not claimed as a task" \
  "$(status "$ai" POST "/tickets/$ticket/messages" '{"body":"Please switch the printer off and on again."}')" 403
# The operator itself, as its own process: the API's address and its token are
# all it is given (no database address), and the fake model stands in for the
# model provider, so nothing leaves this machine. The fake hands every ticket
# to a person.
env -u DATABASE_URL -u ANTHROPIC_API_KEY CYREVA_API_URL="$api" CYREVA_OPERATOR_TOKEN="$ai" CYREVA_OPERATOR_MODEL_KIND=fake \
  node --experimental-strip-types services/operator/src/main.ts > "$work/operator.log" 2>&1 & operator=$!; pids+=($operator)
for _ in $(seq 1 150); do
  [ "$(sql "select count(*) from operator_tasks where clinic_id = '$clinic' and kind = 'ticket' and state <> 'running'")" = 1 ] && break
  sleep 0.2
done
kill "$operator" 2>/dev/null || true
expect "the operator process worked on the ticket and handed it to a person" \
  "$(sql "select state || ' ' || outcome || ' ' || model_id || ' ' || refused_calls from operator_tasks where clinic_id = '$clinic' and kind = 'ticket'")" "handed_off escalated fake-scripted-1 0"
expect "the ticket waits on Cyreva, unassigned, with the operator's internal notes" \
  "$(call "$tech" GET "/tickets/$ticket" | jq -r '[.ticket.status, (.ticket.assignedTo // "nobody"), ([.messages[] | .authorKind + "/" + .visibility] | join(" "))] | join(" | ")')" \
  "waiting_on_cyreva | nobody | staff/public ai_operator/internal ai_operator/internal"
expect "the manager sees none of the operator's notes" \
  "$(call "$mgr" GET "/tickets/$ticket" | jq -r '[.messages[] | .authorKind + "/" + .visibility] | join(" ")')" "staff/public"
grep -q '"event":"fake_model"' "$work/operator.log" || fail "the operator did not say it runs the fake model: $(cat "$work/operator.log")"
expect "a technician replies publicly" \
  "$(call "$tech" POST "/tickets/$ticket/messages" '{"body":"Please switch the printer off and on again."}' | jq -r '.ticket.firstResponseAt != null')" true
expect "technician adds an internal note" \
  "$(call "$tech" POST "/tickets/$ticket/messages" '{"body":"SMOKE-INTERNAL third printer fault this month","visibility":"internal"}' | jq -r .message.visibility)" internal
expect "a manager cannot write an internal note" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $mgr" -H 'content-type: application/json' "$api/v1/clinics/$clinic/tickets/$ticket/messages" -d '{"body":"x","visibility":"internal"}')" 403
seen=$(call "$mgr" GET "/tickets/$ticket")
expect "manager sees the request and the reply" \
  "$(jq -r '[.messages[] | .authorKind + "/" + .visibility] | join(" ")' <<<"$seen")" "staff/public technician/public"
grep -q "SMOKE-INTERNAL" <<<"$seen" && fail "manager was shown the internal note"
expect "provider side sees the notes" "$(call "$tech" GET "/tickets/$ticket" | jq -r '.messages | length')" 5
expect "the AI operator's token cannot resolve a ticket" "$(status "$ai" PATCH "/tickets/$ticket" '{"status":"resolved"}')" 403
resolved=$(call "$tech" PATCH "/tickets/$ticket" '{"status":"resolved"}')
expect "a technician resolves the ticket" "$(jq -r '[.ticket.status, (.ticket.resolvedAt != null)] | join(" ")' <<<"$resolved")" "resolved true"
expect "each ticket step is in the audit log" \
  "$(sql "select string_agg(event, ' ' order by seq) from audit_log where clinic_id = '$clinic' and detail->>'ticket_id' = '$ticket'")" \
  "ticket.opened ticket.message ticket.message ticket.status_changed ticket.message ticket.message ticket.status_changed"
expect "the audit log holds none of the ticket's text" \
  "$(sql "select count(*) from audit_log where detail::text ~ 'SMOKE-|printer'")" 0
grep -q "SMOKE-\|printer" "$work/api.log" "$work/gateway.log" "$work/operator.log" && fail "ticket text was written to a service log"
expect "the operator's audit entries carry ids, fixed words and counts" \
  "$(sql "select string_agg(event, ' ' order by seq) from audit_log where clinic_id = '$clinic' and event like 'operator.task%' and detail->>'kind' = 'ticket'")" \
  "operator.task_claimed operator.task_finished"
echo "ok   ticket text is in no service log"
expect "the ticket created no action request" \
  "$(sql "select count(*) from action_requests where clinic_id = '$clinic'")" "$requests_before"

# An account command is work for the connector, never for a device.
expect "Microsoft 365 is not configured on this API and the clinic has no link" \
  "$(call "$mgr" GET /integrations/microsoft365 | jq -c .)" '{"configured":false,"integration":null}'
user=$(sql "select id from users where clinic_id = '$clinic' order by created_at limit 1")
lock=$(call "$tech" POST /actions "{\"action\":\"account.lock\",\"targetId\":\"$user\"}")
expect "technician's account lock is dispatched" "$(jq -r .status <<<"$lock")" dispatched
lock_id=$(jq -r .id <<<"$lock")
# A made-up client ID and secret: the connector needs a configuration to
# start and, with no connected clinic, never uses it.
M365_CLIENT_ID=00000000-0000-4000-8000-000000000000 M365_CLIENT_SECRET="smoke-$(head -c 18 /dev/urandom | base64 | tr -d '/+=')" \
  node --experimental-strip-types services/connector/src/main.ts --once > "$work/connector.log" 2>&1 \
  || fail "connector pass failed"
grep -q "OBSERVE MODE" "$work/connector.log" || fail "connector did not announce observe mode"
expect "connector refuses the lock: no Microsoft 365 link" "$(result "$lock_id" resultStatus)" refused
expect "connector says why" "$(result_text "$lock_id")" "Microsoft 365 is not connected for this clinic"
expect "the account command was never sent to the device" \
  "$(sql "select count(*) from audit_log where clinic_id = '$clinic' and actor = 'gateway' and detail->>'action' like 'account.%'")" 0

# Decoys. A second device runs the agent the way a service does (not -once),
# checking in once a minute, so only the prompt check-in after the alert can
# bring the isolate within the time this test waits.
expect "technician records the clinic's care-safe allow-list" \
  "$(call "$tech" PUT /isolation-allow-list '{"allow":["ehr.example.test"]}' | jq -r '.allow | join(",")')" "ehr.example.test"
mkdir "$work/b" "$work/c"
token=$(call "$mgr" POST /enrolment-tokens | jq -r .token)
"$work/agent" -gateway "http://127.0.0.1:$gw_port" -identity "$work/b/identity.json" -enrol-token "$token" \
  -interval 60s -decoy-interval 500ms > "$work/b.log" 2>&1 & agent_b=$!; pids+=($agent_b)
decoy_b="$work/b/Clinic-Records/Patient_Export.csv"
for _ in $(seq 1 50); do
  [ -f "$decoy_b" ] && grep -q "checked in" "$work/b.log" && break
  sleep 0.2
done
[ -f "$decoy_b" ] || fail "agent placed no decoys: $(cat "$work/b.log")"
grep -q "OBSERVE MODE" "$work/b.log" || fail "second agent is not in observe mode"
device_b=$(jq -r .device_id "$work/b/identity.json")
sleep 1.5 # a few looks with nothing changed
expect "placing and watching decoys reports nothing" \
  "$(call "$mgr" GET "/alerts?deviceId=$device_b" | jq -r '.alerts | length')" 0
# What ransomware does to a file: the content is replaced.
head -c 300 /dev/urandom | base64 > "$decoy_b"
alert_b=""
for _ in $(seq 1 100); do
  alert_b=$(call "$mgr" GET "/alerts?deviceId=$device_b" | jq -r '.alerts[0].id // empty')
  [ -n "$alert_b" ] && break
  sleep 0.1
done
[ -n "$alert_b" ] || fail "no alert reached the API: $(cat "$work/b.log")"
seen=$(call "$mgr" GET "/alerts/$alert_b")
expect "the alert names the kind, severity and device" \
  "$(jq -r '[.alert.kind, .alert.severity, .alert.deviceId] | join(" ")' <<<"$seen")" "decoy.touched high $device_b"
expect "its detail is marked untrusted and says what was done to which decoy" \
  "$(jq -c '[.alert.detail.untrusted, .alert.dedupKey.untrusted, .alert.detail.fields.operation, .alert.detail.fields.decoy]' <<<"$seen")" \
  '[true,true,"write","patient-export"]'
# The device reports its result about ten seconds after it got the command.
for _ in $(seq 1 120); do
  seen=$(call "$mgr" GET "/alerts/$alert_b")
  [ "$(jq -r '.alert.response.result // empty' <<<"$seen")" != "" ] && break
  sleep 0.5
done
expect "the isolate was requested by detection:decoy for that device, through the policy engine" \
  "$(jq -r '[.action.requestedBy, .action.requesterId, .action.action, .action.targetId, .action.outcome] | join(" ")' <<<"$seen")" \
  "detection decoy device.isolate $device_b execute"
expect "the command carries the clinic's allow-list and was delivered once" \
  "$(sql "select string_agg(action || '=' || status || ' allow=' || (params->>'allow'), ' ') from commands where target_id = '$device_b'")" \
  "device.isolate=delivered allow=ehr.example.test"
expect "the device, in observe mode, reported it as simulated" \
  "$(jq -r '[.action.resultStatus, (.action.resultDetail | select(.untrusted == true) | .text)] | join(": ")' <<<"$seen")" "simulated: observe mode: nothing was changed"
expect "so the alert is open again and says simulated; it is not called contained" \
  "$(jq -r '[.alert.status, .alert.response.outcome, .alert.response.result] | join(" ")' <<<"$seen")" "open execute simulated"
expect "the isolate was queued within five seconds of the alert" \
  "$(sql "select extract(epoch from c.created_at - a.created_at) < 5 from alerts a join commands c on c.action_request_id = a.action_request_id where a.id = '$alert_b'")" t
grep -q "device.isolate -> simulated" "$work/b.log" || fail "second agent did not simulate the isolate: $(cat "$work/b.log")"
expect "each step of the alert is in the audit log" \
  "$(sql "select string_agg(event, ' ' order by seq) from audit_log where clinic_id = '$clinic' and detail->>'alert_id' = '$alert_b'")" \
  "alert.reported action.requested alert.response alert.response_result"
# A person releases the device and the attack goes on. When the agent carries
# out the release (here: simulates it) it starts a new incident and watches
# the changed decoy again, so the next touch is a new alert with its own
# isolate. Before, the agent sent nothing more about the incident it had
# already reported, and nothing isolated the device again.
release=$(call "$tech" POST /actions "{\"action\":\"device.release\",\"targetId\":\"$device_b\"}")
[ -n "$(jq -r '.id // empty' <<<"$release")" ] || fail "the release was not requested: $release"
for _ in $(seq 1 180); do
  grep -q "device.release -> simulated" "$work/b.log" && break
  sleep 0.5
done
grep -q "device.release -> simulated" "$work/b.log" || fail "second agent did not get the release: $(cat "$work/b.log")"
grep -q "the device was released: changes from now on are a new incident" "$work/b.log" || fail "second agent did not re-arm its decoys: $(cat "$work/b.log")"
head -c 300 /dev/urandom | base64 > "$work/b/Clinic-Records/Passwords.txt"
for _ in $(seq 1 100); do
  seen=$(call "$mgr" GET "/alerts?deviceId=$device_b")
  [ "$(jq -r '.alerts | length' <<<"$seen")" = 2 ] && break
  sleep 0.1
done
expect "a decoy touched after the release is a new alert, not a count on the old one" \
  "$(jq -r --arg old "$alert_b" '[(.alerts | length), (.alerts[] | select(.id != $old) | .severity, .reportCount), (.alerts[] | select(.id == $old) | .reportCount)] | join(" ")' <<<"$seen")" "2 high 1 1"
for _ in $(seq 1 100); do
  [ "$(sql "select count(*) from commands where target_id = '$device_b' and action = 'device.isolate'")" = 2 ] && break
  sleep 0.1
done
expect "and it is answered with a second isolate for that device" \
  "$(sql "select count(*) from commands where target_id = '$device_b' and action = 'device.isolate'")" 2
# The file changed before the release is watched again as it is now.
head -c 300 /dev/urandom | base64 > "$decoy_b"
for _ in $(seq 1 100); do
  seen=$(call "$mgr" GET "/alerts?deviceId=$device_b")
  [ "$(jq -r --arg old "$alert_b" '.alerts[] | select(.id != $old) | .reportCount' <<<"$seen")" = 2 ] && break
  sleep 0.1
done
expect "a further change to the decoy that was already changed is reported again" \
  "$(jq -r --arg old "$alert_b" '[.alerts[] | select(.id != $old) | .severity, .reportCount] | join(" ")' <<<"$seen")" "high 2"
kill "$agent_b" 2>/dev/null || true

# A decoy whose modification time is moved again and again (a sync tool, or
# anyone with `touch`) must not use up the device's allowance of reports: the
# agent sends one report for it, and the attack that follows is still
# reported and answered within seconds.
# This device is also given a folder staff can write to (-decoy-dir, by its
# real path); the second device above has only the default directory, which
# is the agent's own account's alone.
mkdir "$work/d" "$work/d-docs"
token=$(call "$mgr" POST /enrolment-tokens | jq -r .token)
"$work/agent" -gateway "http://127.0.0.1:$gw_port" -identity "$work/d/identity.json" -enrol-token "$token" \
  -decoy-dir "$(cd "$work/d-docs" && pwd -P)" \
  -interval 60s -decoy-interval 200ms > "$work/d.log" 2>&1 & agent_d=$!; pids+=($agent_d)
decoy_d="$work/d/Clinic-Records/Passwords.txt"
for _ in $(seq 1 50); do
  [ -f "$decoy_d" ] && grep -q "checked in" "$work/d.log" && break
  sleep 0.2
done
[ -f "$decoy_d" ] || fail "fourth agent placed no decoys: $(cat "$work/d.log")"
device_d=$(jq -r .device_id "$work/d/identity.json")
expect "the device says at check-in how many decoys it watches, and in how many folders staff can write to" \
  "$(call "$mgr" GET /devices | jq -r --arg d "$device_d" '.devices[] | select(.id == $d) | [.facts["decoys.state"].text, .facts["decoys.watched"].text, .facts["decoys.staff_dirs"].text] | join(" ")')" "watching 6 1"
grep -q "NO DECOY WHERE STAFF CAN WRITE" "$work/d.log" && fail "fourth agent says no decoy is where staff can write: $(cat "$work/d.log")"
expect "a device with only the default decoy directory says that staff cannot trip a decoy there" \
  "$(call "$mgr" GET /devices | jq -r --arg d "$device_b" '.devices[] | select(.id == $d) | .facts["decoys.staff_dirs"].text')" "0"
grep -q "NO DECOY WHERE STAFF CAN WRITE" "$work/b.log" || fail "second agent did not say that no decoy is where staff can write: $(cat "$work/b.log")"
for i in $(seq 1 35); do touch -d "@$((1700000000 + i * 1000))" "$decoy_d"; sleep 0.25; done
sleep 1
expect "35 touches of a decoy are one report, at low, and no isolate" \
  "$(call "$mgr" GET "/alerts?deviceId=$device_d" | jq -r '[(.alerts | length), .alerts[0].severity, .alerts[0].reportCount, (.alerts[0].response.outcome // "none")] | join(" ")')" "1 low 1 none"
head -c 300 /dev/urandom | base64 > "$decoy_d"
for _ in $(seq 1 100); do
  seen=$(call "$mgr" GET "/alerts?deviceId=$device_d")
  [ "$(jq -r '.alerts[0].response.outcome // empty' <<<"$seen")" != "" ] && break
  sleep 0.1
done
expect "the write that follows raises the same alert to high with a second report" \
  "$(jq -r '[(.alerts | length), .alerts[0].severity, .alerts[0].reportCount] | join(" ")' <<<"$seen")" "1 high 2"
# The second isolation in a clinic within the hour runs pending a manager's
# confirmation; either way the command is queued.
expect "and it is answered with an isolate for that device" \
  "$(sql "select count(*) from commands where target_id = '$device_d' and action = 'device.isolate'")" 1
grep -q "counted here and not sent" "$work/d.log" || fail "fourth agent did not keep the repeated touches to itself: $(cat "$work/d.log")"
kill "$agent_d" 2>/dev/null || true

# With the kill switch on, a touched decoy on another device is still
# reported and recorded, and nothing is sent to that device.
expect "manager turns the kill switch on" "$(call "$mgr" PUT /ai-kill-switch '{"on":true}' | jq -r .on)" true
agent_c() { "$work/agent" -gateway "http://127.0.0.1:$gw_port" -identity "$work/c/identity.json" -once "$@" > "$work/c.log" 2>&1; }
token=$(call "$mgr" POST /enrolment-tokens | jq -r .token)
agent_c -enrol-token "$token" || fail "third agent enrolment: $(cat "$work/c.log")"
device_c=$(jq -r .device_id "$work/c/identity.json")
rm "$work/c/Clinic-Records/Passwords.txt"
mv "$work/c/Clinic-Records/Insurance_Claims_Backup.csv" "$work/c/Clinic-Records/Insurance_Claims_Backup.csv.locked"
sleep 6
# This run finds what happened while the agent was not running, reports it,
# waits a moment and checks in.
agent_c || fail "third agent: $(cat "$work/c.log")"
grep -q "0 new command" "$work/c.log" || fail "a command reached the third device with the kill switch on: $(cat "$work/c.log")"
seen=$(call "$mgr" GET "/alerts?deviceId=$device_c")
expect "two decoys gone at once is one alert at critical" \
  "$(jq -r '[(.alerts | length), .alerts[0].severity, .alerts[0].reportCount] | join(" ")' <<<"$seen")" "1 critical 1"
expect "the kill switch stops the isolate; the alert stays open and says why" \
  "$(jq -r '[.alerts[0].status, .alerts[0].response.outcome, .alerts[0].response.reason] | join(" / ")' <<<"$seen")" \
  "open / deny / kill switch is on: no automatic actions"
expect "no command exists for the third device" "$(sql "select count(*) from commands where target_id = '$device_c'")" 0
expect "decoy paths are in no audit entry" \
  "$(sql "select count(*) from audit_log where detail::text ~ 'Clinic-Records|Patient_Export|Passwords|Insurance_Claims'")" 0
grep -q "Clinic-Records\|Patient_Export\|Passwords\|Insurance_Claims" "$work/api.log" "$work/gateway.log" && fail "a decoy path was written to a service log"
grep -q "Clinic-Records\|d-docs" "$work/b.log" "$work/c.log" "$work/d.log" && fail "a decoy path was written to an agent log"
echo "ok   decoy paths are in no service log and no agent log"
echo "smoke test passed"
