// Package agent is the endpoint agent's core: device identity, enrolment
// and the signed check-in loop.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const Version = "0.1.0"

// Identity is the device's identity. DeviceID is empty while enrolment is
// pending: the key exists on disk but the gateway has not confirmed it yet.
// The private key is kept in a file readable only by the service account
// for now; it moves into the TPM or Secure Enclave before any external
// install. On Windows the file mode does not restrict access, so the file
// must live in a directory only the service account can read.
type Identity struct {
	DeviceID   string `json:"device_id"`
	PrivateKey []byte `json:"private_key"`
}

func (id *Identity) Enrolled() bool { return id.DeviceID != "" }

// NewIdentity generates a fresh, not yet enrolled identity.
func NewIdentity() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{PrivateKey: priv}, nil
}

func LoadIdentity(path string) (*Identity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("identity file %s is readable by other users (mode %o); refusing to use it", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("identity file corrupt: %w", err)
	}
	if len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("identity file incomplete")
	}
	return &id, nil
}

// Save writes the identity atomically: a crash leaves either the old file
// or the new one, never a partial one.
func (id *Identity) Save(path string) error {
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// writeFileAtomic writes data to a temporary file in the same directory
// (mode 0600), syncs it and renames it over path.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cyreva-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// DefaultMaxResponseBytes caps how much of a gateway response is read.
const DefaultMaxResponseBytes = 16 << 20

type Client struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time
	// MaxResponseBytes overrides DefaultMaxResponseBytes when positive.
	MaxResponseBytes int64
}

func NewClient(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 30 * time.Second, Transport: directTransport()}, Now: time.Now}
}

func (c *Client) signedPost(ctx context.Context, id *Identity, path string, body []byte, out any) error {
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), id.DeviceID, http.MethodPost, path, body, c.Now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if id.DeviceID != "" {
		req.Header.Set(protocol.HeaderDeviceID, id.DeviceID)
	}
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderSignature, sig)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limit := c.MaxResponseBytes
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("gateway response exceeds %d bytes; not processed", limit)
	}
	if resp.StatusCode/100 != 2 {
		e := &StatusError{Code: resp.StatusCode, Status: resp.Status, Message: string(bytes.TrimSpace(data))}
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			e.RetryAfter = time.Duration(n) * time.Second
		}
		return e
	}
	return json.Unmarshal(data, out)
}

// StatusError is a gateway answer other than success. The gateway's error
// texts are fixed sentences and repeat nothing from the request.
type StatusError struct {
	Code    int
	Status  string
	Message string
	// RetryAfter is the gateway's Retry-After, zero if it gave none.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("gateway returned %s: %s", e.Status, e.Message)
}

// Enrol registers id's key using a one-time token and fills in the device
// ID. The request is signed with the key, proving possession. It is safe to
// call again with the same identity and token if the answer was lost.
//
// The caller must Save the identity BEFORE calling Enrol, so that a crash
// after the token is consumed still leaves the key that owns the enrolment.
func (c *Client) Enrol(ctx context.Context, id *Identity, token, hostname, platform string) error {
	pub := ed25519.PrivateKey(id.PrivateKey).Public().(ed25519.PublicKey)
	body, err := json.Marshal(protocol.EnrolRequest{
		Token:     token,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Hostname:  hostname,
		Platform:  platform,
	})
	if err != nil {
		return err
	}
	pending := &Identity{PrivateKey: id.PrivateKey}
	var resp protocol.EnrolResponse
	if err := c.signedPost(ctx, pending, "/v1/enrol", body, &resp); err != nil {
		return err
	}
	if resp.DeviceID == "" {
		return errors.New("gateway returned no device ID")
	}
	id.DeviceID = resp.DeviceID
	return nil
}

// Checkin sends one signed check-in, reporting facts and acknowledging
// commands received earlier, and returns the commands handed over. The
// gateway rejects more than MaxAcksPerCheckin acks; Inbox.Acks stays within it.
func (c *Client) Checkin(ctx context.Context, id *Identity, facts map[string]json.RawMessage, acks []string) ([]protocol.Command, error) {
	return c.CheckinWithResults(ctx, id, facts, acks, nil)
}

// CheckinWithResults is Checkin that also reports final command results.
// A result acknowledges its command, so its ID need not be in acks.
func (c *Client) CheckinWithResults(ctx context.Context, id *Identity, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	if len(results) > protocol.MaxResultsPerCheckin {
		return nil, fmt.Errorf("%d results in one check-in; the limit is %d", len(results), protocol.MaxResultsPerCheckin)
	}
	for _, r := range results {
		if len(r.Detail) > protocol.MaxResultDetailBytes {
			return nil, fmt.Errorf("result detail longer than %d bytes", protocol.MaxResultDetailBytes)
		}
	}
	if !id.Enrolled() {
		return nil, errors.New("device is not enrolled")
	}
	if len(acks) > MaxAcksPerCheckin {
		return nil, fmt.Errorf("%d acknowledgements in one check-in; the limit is %d", len(acks), MaxAcksPerCheckin)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body, err := json.Marshal(protocol.CheckinRequest{
		AgentVersion: Version,
		Nonce:        hex.EncodeToString(nonce),
		Facts:        facts,
		Acks:         acks,
		Results:      results,
	})
	if err != nil {
		return nil, err
	}
	var resp protocol.CheckinResponse
	err = c.signedPost(ctx, id, "/v1/checkin", body, &resp)
	return resp.Commands, err
}

// OpenTicket sends one signed request that opens a support ticket for this
// device and returns the ticket's number in the clinic. Subject and details
// are sent as given; they are not logged here and must not be logged by the
// caller. The limits are checked first so nothing oversized leaves the machine.
func (c *Client) OpenTicket(ctx context.Context, id *Identity, subject, details string) (protocol.TicketResponse, error) {
	var resp protocol.TicketResponse
	if !id.Enrolled() {
		return resp, errors.New("device is not enrolled")
	}
	if strings.TrimSpace(subject) == "" {
		return resp, errors.New("a ticket needs a subject")
	}
	if utf8.RuneCountInString(subject) > protocol.MaxTicketSubjectChars {
		return resp, fmt.Errorf("subject longer than %d characters", protocol.MaxTicketSubjectChars)
	}
	if len(details) > protocol.MaxTicketDetailsBytes {
		return resp, fmt.Errorf("details longer than %d bytes", protocol.MaxTicketDetailsBytes)
	}
	// The gateway refuses these; saying so here keeps the text on the machine.
	if !protocol.ValidTicketSubject(subject) {
		return resp, errors.New("the subject must be one line of visible text without control characters")
	}
	if !protocol.ValidTicketDetails(details) {
		return resp, errors.New("the details must be text without control characters other than tabs and line breaks")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return resp, err
	}
	body, err := json.Marshal(protocol.TicketRequest{Nonce: hex.EncodeToString(nonce), Subject: subject, Details: details})
	if err != nil {
		return resp, err
	}
	if err := c.signedPost(ctx, id, "/v1/tickets", body, &resp); err != nil {
		return resp, err
	}
	if resp.TicketID == "" {
		return resp, errors.New("gateway returned no ticket")
	}
	return resp, nil
}

// ErrAlertNotAcceptable means an alert was not sent because the gateway
// would refuse it; sending it again cannot help.
var ErrAlertNotAcceptable = errors.New("alert not acceptable: kind, severity, dedup key or detail outside the limits")

// ReportAlert sends one signed alert about this device. A fresh nonce is
// used for every call, so a call repeated after a lost answer is counted by
// the gateway on the alert the dedup key names instead of making a second
// one. The detail may name files; it is not logged here and must not be
// logged by the caller.
func (c *Client) ReportAlert(ctx context.Context, id *Identity, kind, severity, dedupKey string, detail map[string]string) (protocol.AlertResponse, error) {
	var resp protocol.AlertResponse
	if !id.Enrolled() {
		return resp, errors.New("device is not enrolled")
	}
	if !protocol.ValidAlert(kind, severity, dedupKey, detail) {
		return resp, ErrAlertNotAcceptable
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return resp, err
	}
	body, err := json.Marshal(protocol.AlertRequest{
		Nonce: hex.EncodeToString(nonce), Kind: kind, Severity: severity, DedupKey: dedupKey, Detail: detail,
	})
	if err != nil {
		return resp, err
	}
	if err := c.signedPost(ctx, id, "/v1/alerts", body, &resp); err != nil {
		return resp, err
	}
	if resp.AlertID == "" {
		return resp, errors.New("gateway returned no alert")
	}
	return resp, nil
}

// directTransport never uses a proxy from the environment. Isolation keeps
// only the gateway's own address reachable, so a check-in routed through a
// proxy would be cut off and the device could not be released.
func directTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return t
}
