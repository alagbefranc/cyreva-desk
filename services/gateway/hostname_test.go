package gateway_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Names a device may not enrol under: each would break the one line a
// manager reads beside a request to act on that device.
var hostileHostnames = map[string]string{
	"line feed":           "FRONT-DESK-01\nFull ID\n00000000-0000-4000-8000-000000000001",
	"carriage return":     "FRONT-DESK-01\rOther",
	"tab":                 "FRONT\tDESK",
	"escape":              "PC\x1b[31m",
	"delete":              "PC\x7f",
	"c1 next line":        "PC\u0085Other",
	"line separator":      "PC\u2028Other",
	"paragraph separator": "PC\u2029Other",
}

func TestEnrolRefusesAHostnameThatIsNotOneLine(t *testing.T) {
	f := setup(t)
	token := f.token()
	for name, host := range hostileHostnames {
		if _, err := enrolWith(t, f.client, token, host, "windows"); err == nil || !strings.Contains(err.Error(), "400") {
			t.Errorf("%s: enrolment under %q was not refused with 400: %v", name, host, err)
		}
	}
	// Ordinary names, other scripts among them, are still taken, and the
	// refusals did not use the token up.
	if _, err := enrolWith(t, f.client, token, "受付-PC 1 (Réception)", "windows"); err != nil {
		t.Fatalf("an ordinary name was refused, or the token was used up by a refused request: %v", err)
	}
}

// The database refuses the same names by itself, for any writer, and leaves
// a device that already has such a name able to check in.
func TestPGHostnameMustBeOneLine(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	code := func(err error) string {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return pgErr.Code
		}
		return ""
	}

	// The gateway's own function, called as the gateway calls it.
	f.issueToken(t, "enr_hostile", "1 hour")
	sum := sha256.Sum256([]byte("enr_hostile"))
	key := make([]byte, 32)
	for name, host := range hostileHostnames {
		_, err := f.admin.Exec(ctx, "select gateway_enrol($1, $2, 'windows', $3)", sum[:], host, key)
		if code(err) != "CY028" {
			t.Errorf("%s: gateway_enrol took %q: %v", name, host, err)
		}
	}
	if n := f.count(t, "select count(*) from devices"); n != 0 {
		t.Fatalf("%d devices were created under a refused name", n)
	}
	if n := f.count(t, "select count(*) from enrolment_tokens where used_at is not null"); n != 0 {
		t.Fatal("a refused enrolment used its token up")
	}

	// Through the gateway: the same token still enrols under a plain name.
	id, err := enrolWith(t, f.client, "enr_hostile", "front-desk-1", "windows")
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}

	// Any other writer of the column is refused as well.
	_, err = f.admin.Exec(ctx, "update devices set hostname = $2 where id = $1", id.DeviceID, "A\nB")
	if code(err) != "CY028" {
		t.Fatalf("an update to a two-line name was not refused: %v", err)
	}
	_, err = f.admin.Exec(ctx,
		"insert into devices (clinic_id, hostname, platform) values ($1, $2, 'linux')", f.clinic, "A\u2028B")
	if code(err) != "CY028" {
		t.Fatalf("an insert under a two-line name was not refused: %v", err)
	}

	// A row from before the rule keeps working: the device checks in, and
	// its name can be put right.
	f.exec(t, "alter table devices disable trigger devices_hostname_one_line_update")
	f.exec(t, "update devices set hostname = $2 where id = $1", id.DeviceID, "OLD\nNAME")
	f.exec(t, "alter table devices enable trigger devices_hostname_one_line_update")
	if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
		t.Fatalf("a device enrolled earlier under a two-line name can no longer check in: %v", err)
	}
	if got := f.text(t, "select hostname from devices where id = $1", id.DeviceID); got != "OLD\nNAME" {
		t.Fatalf("the existing name was changed to %q", got)
	}
	f.exec(t, "update devices set hostname = 'front-desk-1' where id = $1", id.DeviceID)
}
