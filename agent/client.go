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
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const Version = "0.0.1"

// Identity is the device's enrolled identity. The private key is kept in a
// file readable only by the service account for now; it moves into the TPM
// or Secure Enclave before any external install.
type Identity struct {
	DeviceID   string `json:"device_id"`
	PrivateKey []byte `json:"private_key"`
}

func LoadIdentity(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("identity file corrupt: %w", err)
	}
	if id.DeviceID == "" || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("identity file incomplete")
	}
	return &id, nil
}

func (id *Identity) Save(path string) error {
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

type Client struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time
}

func NewClient(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

func (c *Client) post(ctx context.Context, path string, body []byte, headers map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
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

// Enrol generates a fresh device key and registers it using a one-time token.
func (c *Client) Enrol(ctx context.Context, token, hostname, platform string) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(protocol.EnrolRequest{
		Token:     token,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Hostname:  hostname,
		Platform:  platform,
	})
	if err != nil {
		return nil, err
	}
	var resp protocol.EnrolResponse
	if err := c.post(ctx, "/v1/enrol", body, nil, &resp); err != nil {
		return nil, err
	}
	return &Identity{DeviceID: resp.DeviceID, PrivateKey: priv}, nil
}

// Checkin sends one signed check-in, reporting facts, and returns any
// queued commands.
func (c *Client) Checkin(ctx context.Context, id *Identity, facts map[string]json.RawMessage) ([]protocol.Command, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body, err := json.Marshal(protocol.CheckinRequest{
		AgentVersion: Version,
		Nonce:        hex.EncodeToString(nonce),
		Facts:        facts,
	})
	if err != nil {
		return nil, err
	}
	const path = "/v1/checkin"
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), http.MethodPost, path, body, c.Now())
	var resp protocol.CheckinResponse
	err = c.post(ctx, path, body, map[string]string{
		protocol.HeaderDeviceID:  id.DeviceID,
		protocol.HeaderTimestamp: ts,
		protocol.HeaderSignature: sig,
	}, &resp)
	return resp.Commands, err
}
