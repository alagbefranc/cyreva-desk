package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// PGStore talks to Postgres as the cyreva_gateway role, which has no table
// access: it can only call the gateway_* functions.
//
// SET ROLE is not a boundary: the session can RESET ROLE back to its login.
// So the login itself must be powerless: either cyreva_gateway, or a
// NOINHERIT role whose only right is to switch to it. PrivilegedLogin tells
// the two cases apart and the gateway command refuses the unsafe one.
type PGStore struct {
	pool *pgxpool.Pool
}

// PGOptions bounds how long one gateway call may hold a pooled connection.
// The zero value means the defaults.
//
// These two are the only things that end a call once it has been sent. The
// request's deadline is used while waiting for a connection and is then set
// aside (see sent): giving up a running call would not stop it reliably, and
// it could commit after the device had been told that nothing was written.
// Each gateway function is one statement, so StatementTimeout bounds the
// whole call.
type PGOptions struct {
	// LockTimeout is how long a call waits for any one lock, in practice the
	// clinic's audit lock, before Postgres ends it with 55P03 and the gateway
	// answers 503. It is set on every pooled session (lock_timeout).
	LockTimeout time.Duration
	// StatementTimeout ends a call that runs longer than this for any other
	// reason (statement_timeout, 57014).
	StatementTimeout time.Duration
}

const (
	// DefaultLockTimeout is the lock wait the API's own transactions allow.
	DefaultLockTimeout      = 5 * time.Second
	DefaultStatementTimeout = 12 * time.Second
	// MinPoolConns is the pool size used unless the connection string sets
	// pool_max_conns. pgx would otherwise take max(4, number of CPUs). See
	// Limits in server.go for what the size has to cover.
	MinPoolConns = 8
)

// deadlockAttempts is how often a call is made when Postgres ends it as a
// deadlock victim.
const deadlockAttempts = 3

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func NewPGStore(ctx context.Context, databaseURL string) (*PGStore, error) {
	return NewPGStoreWith(ctx, databaseURL, PGOptions{})
}

func NewPGStoreWith(ctx context.Context, databaseURL string, opts PGOptions) (*PGStore, error) {
	if opts.LockTimeout <= 0 {
		opts.LockTimeout = DefaultLockTimeout
	}
	if opts.StatementTimeout <= 0 {
		opts.StatementTimeout = DefaultStatementTimeout
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(databaseURL, "pool_max_conns") && cfg.MaxConns < MinPoolConns {
		cfg.MaxConns = MinPoolConns
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		// Session settings, so they hold for every call made on this
		// connection. Neither needs a privilege.
		if _, err := c.Exec(ctx, "select set_config('lock_timeout', $1, false), set_config('statement_timeout', $2, false)",
			fmt.Sprintf("%dms", opts.LockTimeout.Milliseconds()),
			fmt.Sprintf("%dms", opts.StatementTimeout.Milliseconds())); err != nil {
			return err
		}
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

// sent runs fn on a pooled connection. Waiting for the connection ends with
// ctx (ErrBusy: nothing was sent). fn itself gets a context that carries
// ctx's values but not its deadline or cancellation, so a call that Postgres
// has received is waited for until Postgres answers. What ends it then is
// lock_timeout, statement_timeout or the loss of the connection.
func (s *PGStore) sent(ctx context.Context, fn func(ctx context.Context, c *pgxpool.Conn) error) error {
	c, err := s.pool.Acquire(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ErrBusy
		}
		return err
	}
	defer c.Release()
	return fn(context.WithoutCancel(ctx), c)
}

func (s *PGStore) EnrolClinic(ctx context.Context, token string, key ed25519.PublicKey) (string, error) {
	var clinic *string
	err := s.pool.QueryRow(ctx, "select gateway_enrol_clinic($1, $2)::text", hashToken(token), []byte(key)).Scan(&clinic)
	if err != nil {
		// A read: giving it up at the deadline leaves nothing behind.
		if ctx.Err() != nil {
			return "", ErrBusy
		}
		return "", mapCheckinError(err)
	}
	if clinic == nil {
		return "", ErrTokenInvalid
	}
	return *clinic, nil
}

func (s *PGStore) Enrol(ctx context.Context, token string, d Device) (string, error) {
	var id *string
	err := againAfterDeadlock(ctx, func() error {
		id = nil
		return s.sent(ctx, func(ctx context.Context, c *pgxpool.Conn) error {
			return c.QueryRow(ctx, "select gateway_enrol($1, $2, $3, $4)::text",
				hashToken(token), d.Hostname, d.Platform, []byte(d.PublicKey)).Scan(&id)
		})
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", ErrKeyInUse
	}
	if errors.As(err, &pgErr) && pgErr.Code == "CY028" {
		return "", ErrHostnameInvalid
	}
	if err != nil {
		return "", mapCheckinError(err)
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

// againAfterDeadlock runs fn, and runs it again, up to deadlockAttempts
// times in all, while Postgres ends it as a deadlock victim. Each gateway
// function is one statement, so a deadlock leaves nothing behind and the
// call can simply be made again. It waits a short, uneven time first, so
// that two calls that collided do not meet again at once. The lock order
// (ADR 0008) makes a deadlock unreachable for the product's own
// transactions; this is a second line, for a session outside that order.
func againAfterDeadlock(ctx context.Context, fn func() error) error {
	for attempt := 1; ; attempt++ {
		err := fn()
		var pgErr *pgconn.PgError
		if attempt >= deadlockAttempts || !errors.As(err, &pgErr) || pgErr.Code != "40P01" {
			return err
		}
		pause := time.Duration(attempt) * (20*time.Millisecond + rand.N(60*time.Millisecond))
		select {
		case <-ctx.Done():
			// The victim was rolled back and nothing was sent since.
			return ErrBusy
		case <-time.After(pause):
		}
	}
}

func (s *PGStore) Checkin(ctx context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	if !protocol.ValidNonce(nonce) {
		return nil, ErrNonceInvalid
	}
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
	var cmds []protocol.Command
	err = againAfterDeadlock(ctx, func() error {
		cmds = nil
		return s.sent(ctx, func(ctx context.Context, conn *pgxpool.Conn) error {
			rows, err := conn.Query(ctx,
				"select id::text, action, params from gateway_checkin($1, $2, $3::jsonb, $4::uuid[], $5::jsonb)",
				deviceID, nonce, string(factsJSON), acks, string(resultsJSON))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c protocol.Command
				var params []byte
				if err := rows.Scan(&c.ID, &c.Action, &params); err != nil {
					return err
				}
				if err := json.Unmarshal(params, &c.Params); err != nil {
					return err
				}
				cmds = append(cmds, c)
			}
			return rows.Err()
		})
	})
	if err != nil {
		return nil, mapCheckinError(err)
	}
	return cmds, nil
}

func (s *PGStore) OpenTicket(ctx context.Context, deviceID, nonce, subject, details string) (Ticket, error) {
	// Checked here first, in the order MemoryStore uses: Postgres cannot even
	// receive a NUL or invalid UTF-8. The function checks the same rules again.
	if !protocol.ValidNonce(nonce) {
		return Ticket{}, ErrNonceInvalid
	}
	if !ValidTicketText(subject, details) {
		return Ticket{}, ErrTicketInvalid
	}
	if !uuidPattern.MatchString(deviceID) {
		return Ticket{}, ErrDeviceUnknown
	}
	var t Ticket
	err := againAfterDeadlock(ctx, func() error {
		return s.sent(ctx, func(ctx context.Context, c *pgxpool.Conn) error {
			return c.QueryRow(ctx,
				"select ticket_id::text, ticket_number from gateway_open_ticket($1, $2, $3, $4)",
				deviceID, nonce, subject, details).Scan(&t.ID, &t.Number)
		})
	})
	if err != nil {
		return Ticket{}, mapCheckinError(err)
	}
	return t, nil
}

func (s *PGStore) ReportAlert(ctx context.Context, deviceID, nonce string, a Alert) (AlertReceipt, error) {
	// Checked here first, in the order MemoryStore uses: Postgres cannot even
	// receive a NUL or invalid UTF-8. The function checks the same rules again.
	if !protocol.ValidNonce(nonce) {
		return AlertReceipt{}, ErrNonceInvalid
	}
	if !ValidAlert(a) {
		return AlertReceipt{}, ErrAlertInvalid
	}
	if !uuidPattern.MatchString(deviceID) {
		return AlertReceipt{}, ErrDeviceUnknown
	}
	detail := a.Detail
	if detail == nil {
		detail = map[string]string{}
	}
	detailJSON, err := json.Marshal(detail)
	if err != nil {
		return AlertReceipt{}, err
	}
	var r AlertReceipt
	err = againAfterDeadlock(ctx, func() error {
		return s.sent(ctx, func(ctx context.Context, c *pgxpool.Conn) error {
			return c.QueryRow(ctx,
				"select alert_id::text, repeat, report_count from gateway_report_alert($1, $2, $3, $4, $5, $6::jsonb)",
				deviceID, nonce, a.Kind, a.Severity, a.DedupKey, string(detailJSON)).Scan(&r.ID, &r.Repeat, &r.Count)
		})
	})
	if err != nil {
		return AlertReceipt{}, mapCheckinError(err)
	}
	return r, nil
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
		case "CY004":
			return ErrTicketRate
		case "CY005":
			return ErrTicketInvalid
		case "CY006":
			return ErrNonceInvalid
		case "CY007":
			return ErrAlertInvalid
		case "CY008":
			return ErrAlertRate
		case "40P01", "55P03", "57014":
			// Still a deadlock victim after every attempt, a lock wait that
			// ran out, or the statement timeout. Postgres ended the
			// statement and rolled it back: nothing was written.
			return ErrBusy
		}
	}
	// Only reachable for a call that was not sent: a sent call runs without
	// the request's deadline (see sent).
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrBusy
	}
	// Anything else is not known to have written nothing (a lost connection
	// can hide a commit), so it is not "busy": the gateway answers 500.
	return err
}
