package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// PGStore talks to Postgres as the cyreva_gateway role, which has no table
// access: it can only call the three gateway_* functions.
//
// SET ROLE is not a boundary: the session can RESET ROLE back to its login.
// So the login itself must be powerless: either cyreva_gateway, or a
// NOINHERIT role whose only right is to switch to it. PrivilegedLogin tells
// the two cases apart and the gateway command refuses the unsafe one.
type PGStore struct {
	pool *pgxpool.Pool
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func NewPGStore(ctx context.Context, databaseURL string) (*PGStore, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "set role cyreva_gateway")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PGStore{pool: pool}, nil
}

func (s *PGStore) Close() { s.pool.Close() }

// PrivilegedLogin reports why the login role is unsafe for a gateway, or ""
// when it is not. It looks at session_user, which SET ROLE does not change.
func (s *PGStore) PrivilegedLogin(ctx context.Context) (string, error) {
	var login string
	var super, bypass, owner, reads bool
	err := s.pool.QueryRow(ctx, `
		select session_user::text, r.rolsuper, r.rolbypassrls,
		       coalesce((select pg_has_role(session_user, c.relowner, 'MEMBER')
		                 from pg_class c where c.oid = to_regclass('public.devices')), false),
		       coalesce(has_table_privilege(session_user, to_regclass('public.devices'), 'select'), false)
		from pg_roles r where r.rolname = session_user`).Scan(&login, &super, &bypass, &owner, &reads)
	if err != nil {
		return "", err
	}
	switch {
	case super:
		return fmt.Sprintf("login role %q is a superuser", login), nil
	case bypass:
		return fmt.Sprintf("login role %q has BYPASSRLS", login), nil
	case owner:
		return fmt.Sprintf("login role %q owns the devices table or can act as its owner", login), nil
	case reads:
		return fmt.Sprintf("login role %q can read the devices table", login), nil
	}
	return "", nil
}

// RequireRestrictedLogin returns an error when the login role is privileged.
// With allowPrivileged (development only) it warns through warn instead.
func (s *PGStore) RequireRestrictedLogin(ctx context.Context, allowPrivileged bool, warn func(format string, args ...any)) error {
	reason, err := s.PrivilegedLogin(ctx)
	if err != nil {
		return fmt.Errorf("checking the login role: %w", err)
	}
	if reason == "" {
		return nil
	}
	if !allowPrivileged {
		return fmt.Errorf("%s: a compromised gateway could RESET ROLE and reach every clinic's data; "+
			"connect as a NOINHERIT login that can only SET ROLE cyreva_gateway "+
			"(or set CYREVA_ALLOW_PRIVILEGED_DB=1 for local development)", reason)
	}
	warn("WARNING: %s. CYREVA_ALLOW_PRIVILEGED_DB=1 is set, so the gateway starts anyway. "+
		"The database does NOT confine this gateway. Never run it like this outside development.", reason)
	return nil
}

func (s *PGStore) Enrol(ctx context.Context, token string, d Device) (string, error) {
	var id *string
	err := s.pool.QueryRow(ctx, "select gateway_enrol($1, $2, $3, $4)::text",
		hashToken(token), d.Hostname, d.Platform, []byte(d.PublicKey)).Scan(&id)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", ErrKeyInUse
	}
	if err != nil {
		return "", err
	}
	if id == nil {
		return "", ErrTokenInvalid
	}
	return *id, nil
}

func (s *PGStore) Device(ctx context.Context, id string) (Device, error) {
	if !uuidPattern.MatchString(id) {
		return Device{}, ErrDeviceUnknown
	}
	d := Device{ID: id}
	var key []byte
	err := s.pool.QueryRow(ctx,
		"select clinic_id::text, hostname, platform, public_key from gateway_device($1)", id).
		Scan(&d.ClinicID, &d.Hostname, &d.Platform, &key)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrDeviceUnknown
	}
	if err != nil {
		return Device{}, err
	}
	d.PublicKey = ed25519.PublicKey(key)
	return d, nil
}

func (s *PGStore) Checkin(ctx context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	if !uuidPattern.MatchString(deviceID) {
		return nil, ErrDeviceUnknown
	}
	if facts == nil {
		facts = map[string]json.RawMessage{}
	}
	factsJSON, err := json.Marshal(facts)
	if err != nil {
		return nil, err
	}
	if acks == nil {
		acks = []string{}
	}
	for _, a := range acks {
		if !uuidPattern.MatchString(a) {
			return nil, errors.New("acknowledged command ID is not a UUID")
		}
	}
	// The function ignores entries it cannot use, so they are passed as given.
	if results == nil {
		results = []protocol.CommandResult{}
	}
	resultsJSON, err := json.Marshal(results)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx,
		"select id::text, action, params from gateway_checkin($1, $2, $3::jsonb, $4::uuid[], $5::jsonb)",
		deviceID, nonce, string(factsJSON), acks, string(resultsJSON))
	if err != nil {
		return nil, mapCheckinError(err)
	}
	defer rows.Close()
	var cmds []protocol.Command
	for rows.Next() {
		var c protocol.Command
		var params []byte
		if err := rows.Scan(&c.ID, &c.Action, &params); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(params, &c.Params); err != nil {
			return nil, err
		}
		cmds = append(cmds, c)
	}
	return cmds, mapCheckinError(rows.Err())
}

func mapCheckinError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "CY001":
			return ErrReplay
		case "CY002":
			return ErrDeviceUnknown
		case "CY003":
			return ErrTooOften
		}
	}
	return err
}
