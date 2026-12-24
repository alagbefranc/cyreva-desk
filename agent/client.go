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
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const Version = "0.0.2"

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
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".identity-*")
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

type Client struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time
}

func NewClient(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("gateway returned %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	return json.Unmarshal(data, out)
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
// commands received earlier, and returns the commands handed over.
func (c *Client) Checkin(ctx context.Context, id *Identity, facts map[string]json.RawMessage, acks []string) ([]protocol.Command, error) {
	if !id.Enrolled() {
		return nil, errors.New("device is not enrolled")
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
	})
	if err != nil {
		return nil, err
	}
	var resp protocol.CheckinResponse
	err = c.signedPost(ctx, id, "/v1/checkin", body, &resp)
	return resp.Commands, err
}

// Inbox tracks commands across check-ins: which have been received and
// still need acknowledging, and which have been seen before, so that a
// command handed over twice is only acted on once.
type Inbox struct {
	seen    map[string]bool
	pending []string
}

func NewInbox() *Inbox { return &Inbox{seen: map[string]bool{}} }

// Acks returns the command IDs to acknowledge at the next check-in.
func (b *Inbox) Acks() []string { return append([]string(nil), b.pending...) }

// Receive records a successful check-in that carried acks and returned
// cmds. It returns only the commands not seen before.
func (b *Inbox) Receive(acked []string, cmds []protocol.Command) []protocol.Command {
	done := map[string]bool{}
	for _, id := range acked {
		done[id] = true
	}
	var still []string
	for _, id := range b.pending {
		if !done[id] {
			still = append(still, id)
		}
	}
	b.pending = still
	var fresh []protocol.Command
	for _, c := range cmds {
		if !b.seen[c.ID] {
			b.seen[c.ID] = true
			fresh = append(fresh, c)
		}
		// Acknowledge again even if seen: the earlier ack may have been lost.
		already := false
		for _, id := range b.pending {
			if id == c.ID {
				already = true
			}
		}
		if !already {
			b.pending = append(b.pending, c.ID)
		}
	}
	return fresh
}
