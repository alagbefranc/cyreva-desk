package gateway_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// The same rules as TestMemoryResultRules, against gateway_checkin.
func TestPGResultRules(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	store, err := gateway.NewPGStore(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	n := 0
	testResultRules(t, &resultHarness{
		store: store,
		newDevice: func(t *testing.T) string {
			n++
			return f.enrolNew(t, fmt.Sprintf("enr_rules_%d", n)).DeviceID
		},
		queue: func(t *testing.T, device, action string) string { return f.queue(t, device, action, "technician") },
		result: func(t *testing.T, _, cmd string) (protocol.CommandResult, bool) {
			var status, detail *string
			var at *time.Time
			if err := f.admin.QueryRow(ctx, "select result_status, result_detail, result_at from commands where id = $1", cmd).
				Scan(&status, &detail, &at); err != nil {
				t.Fatal(err)
			}
			if status == nil {
				return protocol.CommandResult{}, false
			}
			if at == nil || detail == nil {
				t.Fatalf("result of %s stored without a time or detail", cmd)
			}
			return protocol.CommandResult{ID: cmd, Status: *status, Detail: *detail}, true
		},
		delivered: func(t *testing.T, _, cmd string) bool {
			return f.text(t, "select status from commands where id = $1", cmd) == "delivered"
		},
		isolated: func(t *testing.T, device string) bool {
			return f.count(t, "select count(*) from devices where id = $1 and isolated", device) == 1
		},
	})
	f.auditIntact(t)
}

// sendOne queues a command, hands it over and returns its ID.
func (f *pgFixture) sendOne(t *testing.T, id *agent.Identity, action, requestedBy string) string {
	t.Helper()
	cmd := f.queue(t, id.DeviceID, action, requestedBy)
	cmds, err := f.client.Checkin(context.Background(), id, nil, nil)
	if err != nil || len(cmds) != 1 || cmds[0].ID != cmd {
		t.Fatalf("hand-over: %v %+v", err, cmds)
	}
	return cmd
}

func (f *pgFixture) report(t *testing.T, id *agent.Identity, acks []string, results ...protocol.CommandResult) []protocol.Command {
	t.Helper()
	cmds, err := f.client.Report(context.Background(), id, nil, acks, results)
	if err != nil {
		t.Fatalf("check-in with results: %v", err)
	}
	return cmds
}

func (f *pgFixture) requestStatus(t *testing.T, cmd string) string {
	t.Helper()
	return f.text(t, `select ar.status from action_requests ar
		join commands c on c.action_request_id = ar.id where c.id = $1`, cmd)
}

func (f *pgFixture) events(t *testing.T, event, cmd string) int {
	t.Helper()
	return f.count(t, "select count(*) from audit_log where event = $1 and actor = 'gateway' and detail->>'command_id' = $2", event, cmd)
}

func TestPGResultIsRecordedAndAudited(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_result")
	cmd := f.sendOne(t, id, "device.isolate", "technician")
	next := f.queue(t, id.DeviceID, "device.restart", "technician")

	// The result arrives without a separate acknowledgement, in a check-in
	// that also collects the next command.
	cmds := f.report(t, id, nil, res(cmd, protocol.ResultSucceeded, "firewall rules applied"))
	if len(cmds) != 1 || cmds[0].ID != next {
		t.Fatalf("commands returned with the result: %+v", cmds)
	}
	if n := f.count(t, `select count(*) from commands where id = $1 and status = 'delivered'
		and delivered_at is not null and result_status = 'succeeded'
		and result_detail = 'firewall rules applied' and result_at is not null`, cmd); n != 1 {
		t.Fatal("command row does not hold the result")
	}
	if got := f.requestStatus(t, cmd); got != "completed" {
		t.Fatalf("action request is %s, want completed", got)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and isolated", id.DeviceID); n != 1 {
		t.Fatal("device not marked isolated")
	}
	// A result is an acknowledgement: the delivery is audited as well.
	if n := f.events(t, "command.delivered", cmd); n != 1 {
		t.Fatalf("delivery audited %d times, want 1", n)
	}
	if n := f.count(t, `select count(*) from audit_log
		where event = 'command.result' and actor = 'gateway' and clinic_id = $3
		  and detail->>'command_id' = $1 and detail->>'device_id' = $2
		  and detail->>'action' = 'device.isolate' and detail->>'status' = 'succeeded'
		  and detail->>'detail' = 'firewall rules applied'
		  and detail->>'action_request_id' = (select action_request_id::text from commands where id = $1::uuid)`,
		cmd, id.DeviceID, f.clinic); n != 1 {
		t.Fatalf("command.result audited %d times with the expected detail, want 1", n)
	}

	// A repeated result, even a different one, changes nothing and adds no audit row.
	before := f.count(t, "select count(*) from audit_log")
	f.report(t, id, nil, res(cmd, protocol.ResultFailed, "changed my mind"))
	f.report(t, id, []string{cmd}, res(cmd, protocol.ResultSucceeded, "firewall rules applied"))
	if n := f.count(t, "select count(*) from audit_log"); n != before {
		t.Fatalf("repeated results grew the audit log from %d to %d rows", before, n)
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and result_status = 'succeeded' and result_detail = 'firewall rules applied'", cmd); n != 1 {
		t.Fatal("a repeated result overwrote the first")
	}
	if got := f.requestStatus(t, cmd); got != "completed" {
		t.Fatalf("action request became %s after a repeated result", got)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and isolated", id.DeviceID); n != 1 {
		t.Fatal("a repeated result cleared the isolation flag")
	}
	f.auditIntact(t)
}

func TestPGResultStatusDecidesTheRequestStatus(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_map")
	for status, want := range map[string]string{
		protocol.ResultSucceeded: "completed",
		protocol.ResultFailed:    "failed",
		protocol.ResultRefused:   "failed",
		protocol.ResultSimulated: "dispatched",
	} {
		cmd := f.sendOne(t, id, "device.restart", "technician")
		f.report(t, id, nil, res(cmd, status, ""))
		if got := f.requestStatus(t, cmd); got != want {
			t.Errorf("%s result: action request is %s, want %s", status, got, want)
		}
		if n := f.count(t, `select count(*) from audit_log where event = 'command.result'
			and detail->>'command_id' = $1 and detail->>'status' = $2 and detail->>'detail' = ''`, cmd, status); n != 1 {
			t.Errorf("%s result audited %d times, want 1", status, n)
		}
	}
	// A result after a plain acknowledgement does not audit the delivery twice.
	cmd := f.sendOne(t, id, "device.restart", "technician")
	f.report(t, id, []string{cmd})
	f.report(t, id, nil, res(cmd, protocol.ResultSucceeded, ""))
	if d, r := f.events(t, "command.delivered", cmd), f.events(t, "command.result", cmd); d != 1 || r != 1 {
		t.Fatalf("%d delivered and %d result audit rows, want 1 and 1", d, r)
	}
	if got := f.requestStatus(t, cmd); got != "completed" {
		t.Fatalf("action request is %s", got)
	}
	f.auditIntact(t)
}

func TestPGAnotherDeviceCannotReportAResult(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_owner")
	cmd := f.sendOne(t, id, "device.isolate", "technician")

	sameClinic := f.enrolNew(t, "enr_neighbour")
	// A device of another clinic.
	var otherClinic string
	if err := f.admin.QueryRow(ctx, `insert into clinics (provider_id, name, jurisdiction)
		select provider_id, 'Other', 'CA-MB' from clinics where id = $1 returning id::text`, f.clinic).Scan(&otherClinic); err != nil {
		t.Fatal(err)
	}
	home := f.clinic
	f.clinic = otherClinic
	foreign := f.enrolNew(t, "enr_foreign")
	f.clinic = home

	before := f.count(t, "select count(*) from audit_log where event like 'command.%'")
	for _, thief := range []*agent.Identity{sameClinic, foreign} {
		f.report(t, thief, nil, res(cmd, protocol.ResultSucceeded, "forged"))
		f.report(t, thief, []string{cmd}, res(cmd, protocol.ResultFailed, "forged"))
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and status = 'sent' and result_status is null and result_at is null", cmd); n != 1 {
		t.Fatal("another device's result changed the command")
	}
	if got := f.requestStatus(t, cmd); got != "dispatched" {
		t.Fatalf("action request is %s after a forged result", got)
	}
	if n := f.count(t, "select count(*) from devices where isolated"); n != 0 {
		t.Fatal("a forged result marked a device isolated")
	}
	if n := f.count(t, "select count(*) from audit_log where event like 'command.%'"); n != before {
		t.Fatalf("forged results wrote %d audit rows", n-before)
	}
	for _, c := range []string{home, otherClinic} {
		var broken *int64
		if err := f.admin.QueryRow(ctx, "select audit_log_verify($1)", c).Scan(&broken); err != nil || broken != nil {
			t.Fatalf("audit chain of %s broken: %v %v", c, err, broken)
		}
	}
}

func TestPGResultForAQueuedCommandIsIgnored(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_early")
	cmd := f.queue(t, id.DeviceID, "device.isolate", "technician")
	cmds := f.report(t, id, nil, res(cmd, protocol.ResultSucceeded, "guessed"))
	if len(cmds) != 1 || cmds[0].ID != cmd {
		t.Fatalf("the command was not handed over: %+v", cmds)
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and status = 'sent' and result_status is null", cmd); n != 1 {
		t.Fatal("a result for a queued command was stored")
	}
	if got := f.requestStatus(t, cmd); got != "dispatched" {
		t.Fatalf("action request is %s", got)
	}
	if f.events(t, "command.result", cmd)+f.events(t, "command.delivered", cmd) != 0 {
		t.Fatal("a result for a queued command was audited")
	}
	if n := f.count(t, "select count(*) from devices where isolated"); n != 0 {
		t.Fatal("device marked isolated")
	}
}

func TestPGResultAfterCancel(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_cancelled")
	cmd := f.sendOne(t, id, "device.isolate", "ai_operator")
	// What the API's kill-switch handler does to a command the device holds.
	f.exec(t, "update commands set status = 'cancelled' where id = $1", cmd)
	f.exec(t, "update action_requests set status = 'cancelled' where id = (select action_request_id from commands where id = $1)", cmd)

	f.report(t, id, nil, res(cmd, protocol.ResultSucceeded, "already isolated"))
	if n := f.count(t, `select count(*) from commands where id = $1 and status = 'cancelled' and delivered_at is null
		and result_status = 'succeeded' and result_detail = 'already isolated' and result_at is not null`, cmd); n != 1 {
		t.Fatal("result of a cancelled command not stored, or the command left 'cancelled'")
	}
	if got := f.requestStatus(t, cmd); got != "cancelled" {
		t.Fatalf("action request is %s, want cancelled", got)
	}
	audited := func() int {
		return f.count(t, `select count(*) from audit_log
			where event = 'command.result_after_cancel' and actor = 'gateway'
			  and detail->>'command_id' = $1 and detail->>'device_id' = $2
			  and detail->>'action' = 'device.isolate' and detail->>'status' = 'succeeded'
			  and (detail->>'detail_bytes')::int = length('already isolated') and not detail ? 'detail'
			  and detail ? 'action_request_id'
			  and (detail->>'was_sent')::boolean`, cmd, id.DeviceID)
	}
	// A command the AI operator requested: the audit entry holds the size of the device's text, not the text (migration 0011).
	if audited() != 1 {
		t.Fatalf("command.result_after_cancel audited %d times, want 1", audited())
	}
	if f.events(t, "command.result", cmd)+f.events(t, "command.delivered", cmd) != 0 {
		t.Fatal("a cancelled command was recorded as delivered or as an ordinary result")
	}
	// The device did isolate itself; the flag says so.
	if n := f.count(t, "select count(*) from devices where id = $1 and isolated", id.DeviceID); n != 1 {
		t.Fatal("device that isolated itself is not marked isolated")
	}

	// Repeats, with or without an acknowledgement, add nothing.
	before := f.count(t, "select count(*) from audit_log")
	f.report(t, id, nil, res(cmd, protocol.ResultFailed, "again"))
	f.report(t, id, []string{cmd}, res(cmd, protocol.ResultSucceeded, "already isolated"))
	f.report(t, id, []string{cmd})
	if n := f.count(t, "select count(*) from audit_log"); n != before {
		t.Fatalf("repeats grew the audit log from %d to %d rows", before, n)
	}
	if n := f.count(t, "select count(*) from audit_log where event = 'command.result_after_cancel'"); n != 1 {
		t.Fatalf("%d command.result_after_cancel rows, want 1", n)
	}

	// A command cancelled before it was ever handed over has no result: the
	// device cannot have acted on it, so the report is ignored.
	other := f.enrolNew(t, "enr_never_sent")
	never := f.queue(t, other.DeviceID, "device.isolate", "ai_operator")
	f.exec(t, "update commands set status = 'cancelled' where id = $1", never)
	f.report(t, other, nil, res(never, protocol.ResultSucceeded, ""))
	if n := f.count(t, `select count(*) from audit_log where event = 'command.result_after_cancel'
		and detail->>'command_id' = $1`, never); n != 0 {
		t.Fatal("a result for a never-sent cancelled command was recorded")
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and result_status is not null", never); n != 0 {
		t.Fatal("a never-sent cancelled command holds a result")
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and isolated", other.DeviceID); n != 0 {
		t.Fatal("a command that was never handed over marked the device isolated")
	}
	f.auditIntact(t)
}

// An acknowledgement that came first is not audited a second time by the result.
func TestPGResultAfterAckAfterCancel(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_ack_then_result")
	cmd := f.sendOne(t, id, "device.lock", "ai_operator")
	f.exec(t, "update commands set status = 'cancelled' where id = $1", cmd)
	f.report(t, id, []string{cmd})
	f.report(t, id, []string{cmd}, res(cmd, protocol.ResultSucceeded, ""))
	if a, r := f.events(t, "command.acknowledged_after_cancel", cmd), f.events(t, "command.result_after_cancel", cmd); a != 1 || r != 1 {
		t.Fatalf("%d acknowledged_after_cancel and %d result_after_cancel rows, want 1 and 1", a, r)
	}
	f.auditIntact(t)
}

// Like an acknowledgement, a result reported while the kill switch is on is
// recorded as what the device did; the command is not cancelled after the fact.
func TestPGResultWinsOverKillSwitchInTheSameCheckin(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_kill_result")
	done := f.sendOne(t, id, "device.lock", "ai_operator")
	held := f.queue(t, id.DeviceID, "device.restart", "ai_operator")
	f.exec(t, "update clinics set ai_kill_switch = true where id = $1", f.clinic)

	cmds := f.report(t, id, nil, res(done, protocol.ResultSucceeded, "locked"))
	if len(cmds) != 0 {
		t.Fatalf("AI command handed over while the switch is on: %+v", cmds)
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and status = 'delivered' and result_status = 'succeeded'", done); n != 1 {
		t.Fatal("the finished command was not recorded as delivered with its result")
	}
	if got := f.requestStatus(t, done); got != "completed" {
		t.Fatalf("finished request is %s, want completed", got)
	}
	// The kill switch rule itself still applies to what was not done.
	if got := f.text(t, "select status from commands where id = $1", held); got != "cancelled" {
		t.Fatalf("queued AI command is %s, want cancelled", got)
	}
	if f.events(t, "command.cancelled_by_kill_switch", held) != 1 || f.events(t, "command.cancelled_by_kill_switch", done) != 0 {
		t.Fatal("kill-switch cancellation audited for the wrong commands")
	}
	f.auditIntact(t)
}

// A NUL in the detail must not fail the check-in at the database.
func TestPGDetailWithControlCharactersIsStored(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_nul")
	cmd := f.sendOne(t, id, "device.restart", "technician")
	f.report(t, id, nil, res(cmd, protocol.ResultFailed, "exit\x00code\n1"))
	if got := f.text(t, "select result_detail from commands where id = $1", cmd); got != "exit code 1" {
		t.Fatalf("stored detail %q", got)
	}
}

// The rate limit and the nonce check still come before anything is recorded.
func TestPGResultsDoNotBypassRateLimit(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_rate_result")
	cmd := f.sendOne(t, id, "device.restart", "technician")
	f.exec(t, "update platform_settings set min_checkin_interval_seconds = 60")
	_, err := f.client.Report(context.Background(), id, nil, nil, []protocol.CommandResult{res(cmd, protocol.ResultSucceeded, "")})
	if err == nil {
		t.Fatal("a check-in inside the minimum interval was accepted because it carried a result")
	}
	if n := f.count(t, "select count(*) from commands where id = $1 and status = 'sent' and result_status is null", cmd); n != 1 {
		t.Fatal("a rate-limited check-in recorded a result")
	}
}

// The result step also waits for the clinic's audit lock before it locks a
// command row.
func TestPGResultTakesAuditLockBeforeCommandRow(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_result_lock")
	cmd := f.sendOne(t, id, "device.isolate", "technician")

	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.client.Report(ctx, id, nil, nil, []protocol.CommandResult{res(cmd, protocol.ResultSucceeded, "")})
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for f.count(t, `select count(*) from pg_locks l join pg_database d on d.oid = l.database
		where l.locktype = 'advisory' and not l.granted and d.datname = current_database()`) == 0 {
		select {
		case err := <-done:
			t.Fatalf("check-in finished (%v) without waiting for the audit lock", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("check-in never waited for the audit lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "select 1 from commands where id = $1 for update nowait", cmd); err != nil {
		t.Fatalf("check-in holds the command row while waiting for the audit lock: %v", err)
	}
	tx.Rollback(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_unlock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("check-in did not finish after the audit lock was released")
	}
	if got := f.text(t, "select result_status from commands where id = $1", cmd); got != "succeeded" {
		t.Fatalf("result %s", got)
	}
}

func TestPGOldCheckinSignatureIsGone(t *testing.T) {
	f := setupPG(t)
	if n := f.count(t, "select count(*) from pg_proc where proname = 'gateway_checkin' and pronamespace = 'public'::regnamespace"); n != 1 {
		t.Fatalf("%d gateway_checkin functions, want 1", n)
	}
	if n := f.count(t, `select count(*) from pg_proc where proname = 'gateway_checkin'
		and pg_get_function_identity_arguments(oid) = 'p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[], p_results jsonb'
		and has_function_privilege('cyreva_gateway', oid, 'execute')
		and not has_function_privilege('cyreva_app', oid, 'execute')`); n != 1 {
		t.Fatal("gateway_checkin does not take results, or its execute rights are wrong")
	}
}
