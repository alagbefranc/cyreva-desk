package gateway_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// pgFixture creates a fresh database, applies the real migrations and runs
// the gateway against it through the restricted cyreva_gateway role.
type pgFixture struct {
	admin  *pgx.Conn // superuser connection to the test database
	client *testClient
	clinic string
	url    string
	dbURL  string // superuser URL of the test database
}

func (f *pgFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.admin.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// queue inserts a dispatched action request and its device command, the way
// the API does, and returns the command ID.
func (f *pgFixture) queue(t *testing.T, device, action, requestedBy string) string {
	t.Helper()
	var id string
	err := f.admin.QueryRow(context.Background(), `
		with r as (
			insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
			values ($1, $3, $2, $4, 't', 'execute', 'test', 'dispatched') returning id)
		insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params)
		select $1, id, 'device', $2, $3, '{"mode":"care_safe"}' from r returning id::text`,
		f.clinic, device, action, requestedBy).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func setupPG(t *testing.T) *pgFixture {
	t.Helper()
	return setupPGWith(t, 0, gateway.PGOptions{}, gateway.Limits{})
}

// setupPGWith is setupPG with a pool of poolConns connections (0: the
// default) and the given timeouts and limits.
func setupPGWith(t *testing.T, poolConns int, pgOpts gateway.PGOptions, limits gateway.Limits) *pgFixture {
	t.Helper()
	adminURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL must be set in CI: refusing to skip the database tests")
		}
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	root, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("cyreva_gw_test_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err := root.Exec(ctx, "create database "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(adminURL)
	u.Path = "/" + name
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../../packages/db/migrations/*.sql")
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("no migrations found")
	}
	for _, f := range files {
		sql, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	var clinic string
	err = admin.QueryRow(ctx, `
		with p as (insert into providers (name) values ('P') returning id)
		insert into clinics (provider_id, name, jurisdiction)
		select id, 'Clinic', 'CA-MB' from p returning id::text`).Scan(&clinic)
	if err != nil {
		t.Fatal(err)
	}

	// Tests check in back to back; the rate limit has its own test.
	if _, err := admin.Exec(ctx, "update platform_settings set min_checkin_interval_seconds = 0"); err != nil {
		t.Fatal(err)
	}

	// Tests enrol back to back from one address; the limit per address has
	// its own tests.
	if limits.EnrolPerAddress == 0 {
		limits.EnrolPerAddress = -1
	}

	storeURL := *u
	if poolConns > 0 {
		q := storeURL.Query()
		q.Set("pool_max_conns", fmt.Sprint(poolConns))
		storeURL.RawQuery = q.Encode()
	}
	store, err := gateway.NewPGStoreWith(ctx, storeURL.String(), pgOpts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gateway.NewServerWith(store, limits).Handler())
	t.Cleanup(func() {
		srv.Close()
		store.Close()
		admin.Close(ctx)
		root.Exec(ctx, "drop database if exists "+name)
		root.Close(ctx)
	})
	return &pgFixture{admin: admin, client: newTestClient(srv.URL), clinic: clinic, url: srv.URL, dbURL: u.String()}
}

func (f *pgFixture) issueToken(t *testing.T, token string, ttl string) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	_, err := f.admin.Exec(context.Background(),
		`insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by)
		 values ($1, $2, now() + $3::interval, 'test')`, sum[:], f.clinic, ttl)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *pgFixture) text(t *testing.T, sql string, args ...any) string {
	t.Helper()
	var s string
	if err := f.admin.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *pgFixture) auditIntact(t *testing.T) {
	t.Helper()
	var broken *int64
	if err := f.admin.QueryRow(context.Background(), "select audit_log_verify($1)", f.clinic).Scan(&broken); err != nil || broken != nil {
		t.Fatalf("audit chain broken: %v %v", err, broken)
	}
}

func (f *pgFixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.admin.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPGEnrolCheckinAndCommands(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_good", "1 hour")

	id, err := enrolWith(t, f.client, "enr_good", "front-desk-1", "windows")
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and clinic_id = $2 and public_key is not null", id.DeviceID, f.clinic); n != 1 {
		t.Fatal("device row not created in the token's clinic")
	}
	if n := f.count(t, "select count(*) from audit_log where event = 'device.enrolled'"); n != 1 {
		t.Fatal("enrolment not audited")
	}
	if _, err := enrolWith(t, f.client, "enr_good", "pc-2", "windows"); err == nil {
		t.Fatal("token accepted for a second key")
	}
	// Lost-response retry: same token, same key, same device, no second row.
	retry := &agent.Identity{PrivateKey: id.PrivateKey}
	if err := f.client.Enrol(ctx, retry, "enr_good", "front-desk-1", "windows"); err != nil || retry.DeviceID != id.DeviceID {
		t.Fatalf("retry: %v, device %s vs %s", err, retry.DeviceID, id.DeviceID)
	}
	if n := f.count(t, "select count(*) from devices"); n != 1 {
		t.Fatalf("retry created another device: %d", n)
	}

	// A second device in the same clinic, with its own command.
	f.issueToken(t, "enr_other", "1 hour")
	other, err := enrolWith(t, f.client, "enr_other", "pc-other", "windows")
	if err != nil {
		t.Fatal(err)
	}
	cmdID := f.queue(t, id.DeviceID, "device.isolate", "technician")
	otherCmd := f.queue(t, other.DeviceID, "device.restart", "technician")

	facts := map[string]json.RawMessage{
		"disk.encryption": json.RawMessage(`"off"`),
		"os.platform":     json.RawMessage(`"windows"`),
	}
	cmds, err := f.client.Checkin(ctx, id, facts, nil)
	if err != nil {
		t.Fatalf("checkin: %v", err)
	}
	if len(cmds) != 1 || cmds[0].ID != cmdID || cmds[0].Params["mode"] != "care_safe" {
		t.Fatalf("unexpected commands: %+v", cmds)
	}
	status := func(id string) string {
		var s string
		if err := f.admin.QueryRow(ctx, "select status from commands where id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if status(cmdID) != "sent" || status(otherCmd) != "queued" {
		t.Fatalf("statuses after hand-over: %s / %s", status(cmdID), status(otherCmd))
	}

	// One device cannot acknowledge (and so swallow) another device's command.
	if _, err := f.client.Checkin(ctx, id, facts, []string{otherCmd}); err != nil {
		t.Fatal(err)
	}
	if status(otherCmd) != "queued" {
		t.Fatalf("another device's command was acknowledged: %s", status(otherCmd))
	}

	// Not acknowledged and lease still running: not repeated.
	if cmds, err = f.client.Checkin(ctx, id, facts, nil); err != nil || len(cmds) != 0 {
		t.Fatalf("repeated inside lease: %v %+v", err, cmds)
	}
	// Response lost: once the lease is over it is handed over again.
	f.exec(t, "update commands set sent_at = now() - interval '10 minutes' where id = $1", cmdID)
	if cmds, err = f.client.Checkin(ctx, id, facts, nil); err != nil || len(cmds) != 1 {
		t.Fatalf("not redelivered after lease: %v %+v", err, cmds)
	}
	// Acknowledged: delivered, audited, never handed over again.
	if _, err = f.client.Checkin(ctx, id, facts, []string{cmdID}); err != nil {
		t.Fatal(err)
	}
	if status(cmdID) != "delivered" {
		t.Fatalf("status after ack: %s", status(cmdID))
	}
	if n := f.count(t, "select count(*) from audit_log where event = 'command.delivered' and detail->>'command_id' = $1", cmdID); n != 1 {
		t.Fatalf("delivery audited %d times", n)
	}

	// Unchanged facts are not stored again; a changed one is.
	facts["disk.encryption"] = json.RawMessage(`"on"`)
	if _, err = f.client.Checkin(ctx, id, facts, nil); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "select count(*) from device_facts where device_id = $1", id.DeviceID); n != 3 {
		t.Fatalf("expected 3 fact rows (2 initial + 1 change), got %d", n)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and last_seen_at is not null", id.DeviceID); n != 1 {
		t.Fatal("last seen not recorded")
	}
	var broken *int64
	if err := f.admin.QueryRow(ctx, "select audit_log_verify($1)", f.clinic).Scan(&broken); err != nil || broken != nil {
		t.Fatalf("audit chain broken: %v %v", err, broken)
	}
}

// A kill switch is terminal for AI commands: they are cancelled and audited
// at check-in, and turning the switch off again releases nothing.
func TestPGKillSwitchCancelsAICommands(t *testing.T) {
	for _, sw := range []struct{ name, sql, reason string }{
		{"clinic", "update clinics set ai_kill_switch = %s", "clinic_switch_on"},
		{"global", "update platform_settings set ai_kill_switch = %s", "global_switch_on"},
	} {
		t.Run(sw.name, func(t *testing.T) {
			f := setupPG(t)
			ctx := context.Background()
			f.issueToken(t, "enr_ks", "1 hour")
			id, err := enrolWith(t, f.client, "enr_ks", "pc", "windows")
			if err != nil {
				t.Fatal(err)
			}
			// One AI command already handed over, one still queued, and a
			// technician's command that the switch must not touch.
			aiSent := f.queue(t, id.DeviceID, "device.lock", "ai_operator")
			if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 1 {
				t.Fatalf("hand-over before the switch: %v %+v", err, cmds)
			}
			aiQueued := f.queue(t, id.DeviceID, "device.isolate", "ai_operator")
			tech := f.queue(t, id.DeviceID, "device.restart", "technician")
			f.exec(t, "update commands set sent_at = now() - interval '10 minutes' where id = $1", aiSent)

			f.exec(t, fmt.Sprintf(sw.sql, "true"))
			cmds, err := f.client.Checkin(ctx, id, nil, nil)
			if err != nil || len(cmds) != 1 || cmds[0].ID != tech {
				t.Fatalf("with the switch on: %v %+v", err, cmds)
			}
			for _, c := range []struct{ id, was string }{{aiSent, "sent"}, {aiQueued, "queued"}} {
				if got := f.text(t, "select status from commands where id = $1", c.id); got != "cancelled" {
					t.Errorf("AI command (was %s) is %s, want cancelled", c.was, got)
				}
				if got := f.text(t, `select ar.status from action_requests ar
					join commands c on c.action_request_id = ar.id where c.id = $1`, c.id); got != "cancelled" {
					t.Errorf("request of AI command (was %s) is %s, want cancelled", c.was, got)
				}
				if n := f.count(t, `select count(*) from audit_log
					where event = 'command.cancelled_by_kill_switch' and actor = 'gateway'
					  and detail->>'command_id' = $1 and detail->>'device_id' = $2
					  and detail->>'was' = $3 and detail->>'reason' = $4`,
					c.id, id.DeviceID, c.was, sw.reason); n != 1 {
					t.Errorf("cancellation of AI command (was %s) audited %d times", c.was, n)
				}
			}
			if got := f.text(t, `select ar.status from action_requests ar
				join commands c on c.action_request_id = ar.id where c.id = $1`, tech); got != "dispatched" {
				t.Errorf("technician request is %s", got)
			}

			f.exec(t, fmt.Sprintf(sw.sql, "false"))
			f.exec(t, "update commands set sent_at = now() - interval '10 minutes' where sent_at is not null")
			cmds, err = f.client.Checkin(ctx, id, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range cmds {
				if c.ID != tech {
					t.Fatalf("AI command %s (%s) delivered after the switch was turned off", c.ID, c.Action)
				}
			}
			f.auditIntact(t)
		})
	}
}

// The device is offline for the whole stop, so no check-in sees the switch
// on. Commands from before the switch-off must still not be delivered.
func TestPGKillSwitchOffDoesNotReleaseOlderAICommands(t *testing.T) {
	for _, table := range []string{"clinics", "platform_settings"} {
		t.Run(table, func(t *testing.T) {
			f := setupPG(t)
			ctx := context.Background()
			f.issueToken(t, "enr_off", "1 hour")
			id, err := enrolWith(t, f.client, "enr_off", "pc", "windows")
			if err != nil {
				t.Fatal(err)
			}
			before := f.queue(t, id.DeviceID, "device.isolate", "ai_operator")
			f.exec(t, "update "+table+" set ai_kill_switch = true")
			during := f.queue(t, id.DeviceID, "device.lock", "ai_operator")
			tech := f.queue(t, id.DeviceID, "device.restart", "technician")
			f.exec(t, "update "+table+" set ai_kill_switch = false")
			after := f.queue(t, id.DeviceID, "device.lock", "ai_operator")

			cmds, err := f.client.Checkin(ctx, id, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, c := range cmds {
				got[c.ID] = true
			}
			if got[before] || got[during] {
				t.Fatalf("an AI command from before the switch-off was delivered: %+v", cmds)
			}
			if !got[tech] || !got[after] || len(cmds) != 2 {
				t.Fatalf("want the technician command and the AI command decided after the stop, got %+v", cmds)
			}
			if n := f.count(t, `select count(*) from audit_log
				where event = 'command.cancelled_by_kill_switch'
				  and detail->>'reason' = 'created_before_switch_off'
				  and detail->>'command_id' in ($1, $2)`, before, during); n != 2 {
				t.Fatalf("%d cancellations audited, want 2", n)
			}
			if n := f.count(t, `select count(*) from commands c join action_requests ar on ar.id = c.action_request_id
				where c.id in ($1, $2) and c.status = 'cancelled' and ar.status = 'cancelled'`, before, during); n != 2 {
				t.Fatalf("%d commands and requests cancelled, want 2", n)
			}
			// The off time cannot be set by hand.
			f.exec(t, "update "+table+" set ai_kill_switch_off_at = null")
			if n := f.count(t, "select count(*) from "+table+" where ai_kill_switch_off_at is not null"); n != 1 {
				t.Fatal("ai_kill_switch_off_at was overwritten by a plain update")
			}
		})
	}
}

func TestPGRateLimitAndDuplicateKey(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_a", "1 hour")
	f.issueToken(t, "enr_b", "1 hour")
	id, err := enrolWith(t, f.client, "enr_a", "pc", "windows")
	if err != nil {
		t.Fatal(err)
	}
	// Once the device has checked in, its key cannot be enrolled again, and
	// the attempt leaves the second token unused.
	if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
		t.Fatal(err)
	}
	dup := &agent.Identity{PrivateKey: id.PrivateKey}
	if err := f.client.Enrol(ctx, dup, "enr_b", "pc-2", "windows"); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("duplicate key: %v", err)
	}
	if n := f.count(t, "select count(*) from enrolment_tokens where used_at is not null"); n != 1 {
		t.Fatalf("%d tokens used", n)
	}

	f.exec(t, "update devices set last_seen_at = now() - interval '1 hour'")
	f.exec(t, "update platform_settings set min_checkin_interval_seconds = 30")
	if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Checkin(ctx, id, nil, nil); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("second immediate check-in: %v", err)
	}
}

func TestPGRejectsBadTokensAndUnknownDevices(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_expired", "-1 hour")
	for _, tok := range []string{"enr_expired", "enr_unknown"} {
		if _, err := enrolWith(t, f.client, tok, "pc", "windows"); err == nil {
			t.Errorf("token %s accepted", tok)
		}
	}
	if n := f.count(t, "select count(*) from devices"); n != 0 {
		t.Fatal("a device was created from a bad token")
	}

	f.issueToken(t, "enr_ok", "1 hour")
	id, err := enrolWith(t, f.client, "enr_ok", "pc", "macos")
	if err != nil {
		t.Fatal(err)
	}
	for _, bogus := range []string{"00000000-0000-0000-0000-000000000000", "not-a-uuid", "'; drop table devices; --"} {
		forged := *id
		forged.DeviceID = bogus
		if _, err := f.client.Checkin(ctx, &forged, nil, nil); err == nil {
			t.Errorf("check-in accepted for device %q", bogus)
		}
	}
}

func TestPGGatewayRoleHasNoTableAccess(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "set local role cyreva_gateway"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"devices", "commands", "enrolment_tokens", "audit_log", "api_tokens", "users"} {
		_, err := tx.Exec(ctx, "savepoint s; select 1 from "+table+" limit 1")
		if err == nil {
			t.Errorf("gateway role can read %s", table)
		}
		if _, err := tx.Exec(ctx, "rollback to savepoint s"); err != nil {
			t.Fatal(err)
		}
	}
}
