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
	client *agent.Client
	clinic string
}

func setupPG(t *testing.T) *pgFixture {
	t.Helper()
	adminURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" {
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

	store, err := gateway.NewPGStore(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gateway.NewServer(store).Handler())
	t.Cleanup(func() {
		srv.Close()
		store.Close()
		admin.Close(ctx)
		root.Exec(ctx, "drop database if exists "+name)
		root.Close(ctx)
	})
	return &pgFixture{admin: admin, client: agent.NewClient(srv.URL), clinic: clinic}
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

	id, err := f.client.Enrol(ctx, "enr_good", "front-desk-1", "windows")
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and clinic_id = $2 and public_key is not null", id.DeviceID, f.clinic); n != 1 {
		t.Fatal("device row not created in the token's clinic")
	}
	if n := f.count(t, "select count(*) from audit_log where event = 'device.enrolled'"); n != 1 {
		t.Fatal("enrolment not audited")
	}
	if _, err := f.client.Enrol(ctx, "enr_good", "pc-2", "windows"); err == nil {
		t.Fatal("token accepted twice")
	}

	// Queue a command the way the API does, plus one for a different device.
	_, err = f.admin.Exec(ctx, `
		with r as (
			insert into action_requests (clinic_id, action, target_id, requested_by, requester_id, outcome, reason, status)
			values ($1, 'device.isolate', $2, 'technician', 't', 'execute', 'test', 'dispatched') returning id)
		insert into commands (clinic_id, action_request_id, target_kind, target_id, action, params)
		select $1, id, 'device', x.target, 'device.isolate', '{"mode":"care_safe"}' from r,
		  (values ($2), ('00000000-0000-0000-0000-000000000000')) x(target)`, f.clinic, id.DeviceID)
	if err != nil {
		t.Fatal(err)
	}

	facts := map[string]json.RawMessage{
		"disk.encryption": json.RawMessage(`"off"`),
		"os.platform":     json.RawMessage(`"windows"`),
	}
	cmds, err := f.client.Checkin(ctx, id, facts)
	if err != nil {
		t.Fatalf("checkin: %v", err)
	}
	if len(cmds) != 1 || cmds[0].Action != "device.isolate" || cmds[0].Params["mode"] != "care_safe" {
		t.Fatalf("unexpected commands: %+v", cmds)
	}
	if n := f.count(t, "select count(*) from commands where status = 'queued'"); n != 1 {
		t.Fatalf("another device's command was touched: %d queued", n)
	}
	if n := f.count(t, "select count(*) from devices where id = $1 and last_seen_at is not null", id.DeviceID); n != 1 {
		t.Fatal("last seen not recorded")
	}

	// Unchanged facts are not stored again; a changed one is.
	if cmds, err = f.client.Checkin(ctx, id, facts); err != nil || len(cmds) != 0 {
		t.Fatalf("second checkin: %v %+v", err, cmds)
	}
	facts["disk.encryption"] = json.RawMessage(`"on"`)
	if _, err = f.client.Checkin(ctx, id, facts); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "select count(*) from device_facts where device_id = $1", id.DeviceID); n != 3 {
		t.Fatalf("expected 3 fact rows (2 initial + 1 change), got %d", n)
	}
}

func TestPGRejectsBadTokensAndUnknownDevices(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_expired", "-1 hour")
	for _, tok := range []string{"enr_expired", "enr_unknown"} {
		if _, err := f.client.Enrol(ctx, tok, "pc", "windows"); err == nil {
			t.Errorf("token %s accepted", tok)
		}
	}
	if n := f.count(t, "select count(*) from devices"); n != 0 {
		t.Fatal("a device was created from a bad token")
	}

	f.issueToken(t, "enr_ok", "1 hour")
	id, err := f.client.Enrol(ctx, "enr_ok", "pc", "macos")
	if err != nil {
		t.Fatal(err)
	}
	for _, bogus := range []string{"00000000-0000-0000-0000-000000000000", "not-a-uuid", "'; drop table devices; --"} {
		forged := *id
		forged.DeviceID = bogus
		if _, err := f.client.Checkin(ctx, &forged, nil); err == nil {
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
