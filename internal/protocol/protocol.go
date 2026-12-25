// Package protocol defines the wire contract between the endpoint agent and
// the agent gateway, and the request-signing scheme both sides use.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	HeaderDeviceID  = "X-Cyreva-Device"
	HeaderTimestamp = "X-Cyreva-Timestamp"
	HeaderSignature = "X-Cyreva-Signature"

	// MaxClockSkew bounds how old or how far ahead a signed request may be.
	MaxClockSkew = 5 * time.Minute
)

type EnrolRequest struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"` // base64 ed25519 public key
	Hostname  string `json:"hostname"`
	Platform  string `json:"platform"`
}

type EnrolResponse struct {
	DeviceID string `json:"device_id"`
}

type CheckinRequest struct {
	AgentVersion string `json:"agent_version"`
	// Nonce makes each check-in unique so a captured one cannot be replayed.
	Nonce string `json:"nonce"`
	// Facts are inventory and posture observations, keyed by name.
	Facts map[string]json.RawMessage `json:"facts,omitempty"`
	// Acks lists command IDs received at an earlier check-in. A command is
	// only treated as delivered once it has been acknowledged; until then
	// the gateway hands it over again after a lease.
	Acks []string `json:"acks,omitempty"`
	// Results are final outcomes of commands the device has finished. The
	// gateway treats a result as an acknowledgement too.
	Results []CommandResult `json:"results,omitempty"`
}

// Command is one allow-listed, typed action for the agent to perform.
// There is deliberately no free-form shell command.
// Result statuses a device may report for a command.
const (
	ResultSucceeded = "succeeded" // the action was carried out
	ResultFailed    = "failed"    // it was attempted and did not work
	ResultRefused   = "refused"   // the agent would not attempt it
	ResultSimulated = "simulated" // observe mode: decided, logged, not done
)

// MaxResultsPerCheckin and MaxResultDetailBytes bound what a device may report.
const (
	MaxResultsPerCheckin = 64
	MaxResultDetailBytes = 512
)

// CommandResult is the outcome of one command, reported once it is final.
type CommandResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Detail is a short plain-text explanation. It must not contain secrets
	// or patient data.
	Detail string `json:"detail,omitempty"`
}

type Command struct {
	ID     string            `json:"id"`
	Action string            `json:"action"`
	Params map[string]string `json:"params,omitempty"`
}

type CheckinResponse struct {
	Commands []Command `json:"commands"`
}

// Limits on a ticket opened from a device. The subject is counted in
// characters, the details in bytes.
const (
	MaxTicketSubjectChars = 200
	MaxTicketDetailsBytes = 8000
)

// TicketRequest opens a support ticket from the device. It is signed like a
// check-in. Subject and Details are free text typed by whoever is at the
// computer: they may contain patient information, are stored as given, and
// are never to be logged.
type TicketRequest struct {
	// Nonce makes the request unique so a captured one cannot be replayed.
	Nonce   string `json:"nonce"`
	Subject string `json:"subject"`
	Details string `json:"details,omitempty"`
}

type TicketResponse struct {
	TicketID string `json:"ticket_id"`
	// Number is the ticket's number within the clinic, for people to quote.
	Number int `json:"number"`
}

// Alert kinds a device may report. A kind is a short dotted identifier, so
// more can follow; the gateway accepts only the ones listed here.
const (
	AlertDecoyTouched = "decoy.touched"
)

// Severities of an alert, lowest first.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Limits on what an alert may carry, in bytes.
const (
	MaxAlertDedupKeyLen = 128
	MaxAlertPathBytes   = 1024
	MaxAlertTextBytes   = 256
	MaxAlertDecoyLen    = 64
)

// Members of the detail of a decoy.touched alert. All are optional.
const (
	AlertDetailPath      = "path"      // the decoy that was touched, at most MaxAlertPathBytes
	AlertDetailOperation = "operation" // one of the AlertOp values
	AlertDetailProcess   = "process"   // the program that touched it, at most MaxAlertTextBytes
	AlertDetailUser      = "user"      // the account it ran as, at most MaxAlertTextBytes
	AlertDetailDecoy     = "decoy"     // the agent's name for the decoy: 1 to MaxAlertDecoyLen of A-Z a-z 0-9 _ . : -
)

// What was done to a decoy.
const (
	AlertOpRead     = "read"
	AlertOpWrite    = "write"
	AlertOpRename   = "rename"
	AlertOpDelete   = "delete"
	AlertOpMetadata = "metadata"
	AlertOpOther    = "other"
)

// AlertRequest reports something the agent detected on its own device. It is
// signed like a check-in and sent to POST /v1/alerts.
//
// The platform takes every member as the device's claim. Kind and Severity
// select a fixed rule (today: decoy.touched at high or critical leads to a
// request to isolate THIS device); nothing in Detail or DedupKey is ever read
// to decide anything. Detail may name files, programs and users: it is stored
// and shown to the clinic's manager and Cyreva's staff, and is never to be
// logged.
type AlertRequest struct {
	// Nonce makes the request unique so a captured one cannot be replayed.
	Nonce    string `json:"nonce"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	// DedupKey names "the same thing again": a report with the kind and key
	// of an alert this device raised within the last hour, and that nobody
	// has dismissed or closed, raises that alert's count (and its severity,
	// if this report's is higher) instead of making a new alert. 1 to
	// MaxAlertDedupKeyLen of A-Z a-z 0-9 _ . : -. Use something stable that
	// says nothing by itself, such as the decoy's name or a hash of its path.
	DedupKey string `json:"dedup_key"`
	// Detail is a flat object of strings with a closed list of names per
	// kind; see ValidAlertDetail.
	Detail map[string]string `json:"detail,omitempty"`
}

// AlertResponse is the gateway's answer: 201 for a new alert, 200 for a repeat.
type AlertResponse struct {
	AlertID string `json:"alert_id"`
	// Repeat is true when the report was counted on an existing alert.
	Repeat bool `json:"repeat"`
}

// ValidAlertKind reports whether s is a kind a device may report.
func ValidAlertKind(s string) bool {
	return s == AlertDecoyTouched
}

// ValidAlertSeverity reports whether s is one of the four severities.
func ValidAlertSeverity(s string) bool {
	switch s {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

func alertIdentifier(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// ValidAlertDedupKey reports whether s may be a dedup key.
func ValidAlertDedupKey(s string) bool {
	return alertIdentifier(s, MaxAlertDedupKeyLen)
}

// alertTextForbidden lists the code points a text value in an alert's detail
// may not contain: control characters, line and paragraph separators,
// direction marks and bidirectional controls, characters that show nothing
// (soft hyphen, zero-width and format characters, tags), and U+FFFD, which is
// what a decoder leaves where the bytes sent were not valid UTF-8. A fixed
// list, the same one as alert_text_ok in migration 0009 (and the table in ADR
// 0009), so that Go and Postgres agree whatever Unicode version each has.
var alertTextForbidden = []runeRange{
	{0x0000, 0x001f}, {0x007f, 0x009f}, {0x00ad, 0x00ad}, {0x061c, 0x061c}, {0x180e, 0x180e},
	{0x200b, 0x200f}, {0x2028, 0x202e}, {0x2060, 0x206f}, {0xfeff, 0xfeff}, {0xfff9, 0xfffd},
	{0xe0000, 0xe0fff},
}

// ValidAlertText reports whether s is one line of visible text of 1 to max
// bytes: valid UTF-8 and none of the code points in alertTextForbidden.
// Because U+FFFD is refused, text that a JSON decoder "repaired" (invalid
// bytes, an unpaired surrogate escape) is refused too, not stored rewritten.
func ValidAlertText(s string, max int) bool {
	if len(s) < 1 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if inRanges(r, alertTextForbidden) {
			return false
		}
	}
	return true
}

// ValidAlertDetail reports whether detail may be stored for an alert of this
// kind. The names are a closed list per kind, spelled exactly; any other
// name, or a kind without a list, is refused. Nil and empty are accepted.
// alert_detail_ok (migration 0009) holds the same rules.
func ValidAlertDetail(kind string, detail map[string]string) bool {
	if kind != AlertDecoyTouched {
		return false
	}
	for name, v := range detail {
		switch name {
		case AlertDetailPath:
			if !ValidAlertText(v, MaxAlertPathBytes) {
				return false
			}
		case AlertDetailProcess, AlertDetailUser:
			if !ValidAlertText(v, MaxAlertTextBytes) {
				return false
			}
		case AlertDetailOperation:
			switch v {
			case AlertOpRead, AlertOpWrite, AlertOpRename, AlertOpDelete, AlertOpMetadata, AlertOpOther:
			default:
				return false
			}
		case AlertDetailDecoy:
			if !alertIdentifier(v, MaxAlertDecoyLen) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ValidAlert reports whether everything but the nonce of an alert request is
// acceptable. The agent can check before it sends; the gateway's handler,
// both of its stores and gateway_report_alert check again.
func ValidAlert(kind, severity, dedupKey string, detail map[string]string) bool {
	return ValidAlertKind(kind) && ValidAlertSeverity(severity) && ValidAlertDedupKey(dedupKey) &&
		ValidAlertDetail(kind, detail)
}

// MaxNonceLen is the longest nonce the gateway takes.
const MaxNonceLen = 64

// ValidNonce reports whether s may be used as a request nonce: 1 to
// MaxNonceLen characters from A-Z, a-z, 0-9, "_" and "-". The agent sends 32
// hexadecimal digits. The gateway's handlers, both of its stores and the
// database functions apply this one rule, on check-ins and on tickets.
func ValidNonce(s string) bool {
	if len(s) < 1 || len(s) > MaxNonceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

type runeRange struct{ lo, hi rune }

func inRanges(r rune, ranges []runeRange) bool {
	for _, x := range ranges {
		if r >= x.lo && r <= x.hi {
			return true
		}
	}
	return false
}

// Characters no ticket text may contain: the C0 and C1 control characters
// (Unicode category Cc), the line and paragraph separators (Zl, Zp) and the
// bidirectional embedding, override and isolate controls. They can move a
// reader's cursor, start a terminal control sequence, break a one-line field
// or reorder what is displayed. Details may still hold a tab, a line feed,
// and a carriage return directly before a line feed.
//
// The same ranges are written out in ticket_subject_ok and ticket_body_ok
// (migration 0008) and in services/api/src/tickets.ts; the vectors in
// services/gateway/testdata/ticket_text_vectors.json hold the three together.
var ticketForbidden = []runeRange{
	{0x0000, 0x001f}, {0x007f, 0x009f}, {0x2028, 0x2029}, {0x202a, 0x202e}, {0x2066, 0x2069},
}

// Characters that show nothing: spaces, controls, zero-width and formatting
// characters, fillers, variation selectors and tags. A subject needs at least
// one character outside this list. It is a fixed list, not a Unicode
// property, so that Go, JavaScript and Postgres agree whatever Unicode
// version each was built with.
var ticketInvisible = []runeRange{
	{0x0000, 0x0020}, {0x007f, 0x00a0}, {0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c},
	{0x115f, 0x1160}, {0x1680, 0x1680}, {0x17b4, 0x17b5}, {0x180b, 0x180f}, {0x2000, 0x200f},
	{0x2028, 0x202f}, {0x205f, 0x206f}, {0x2800, 0x2800}, {0x3000, 0x3000}, {0x3164, 0x3164},
	{0xfe00, 0xfe0f}, {0xfeff, 0xfeff}, {0xffa0, 0xffa0}, {0xfff9, 0xfffb}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

// ValidTicketSubject reports whether s may be a ticket's subject: valid
// UTF-8, 1 to MaxTicketSubjectChars characters, none of the forbidden
// characters (so it is one line), and at least one character that shows.
func ValidTicketSubject(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, visible := 0, false
	for _, r := range s {
		n++
		if inRanges(r, ticketForbidden) {
			return false
		}
		if !inRanges(r, ticketInvisible) {
			visible = true
		}
	}
	return visible && n <= MaxTicketSubjectChars
}

// ValidTicketBody reports whether s may be a message body: valid UTF-8, 1 to
// MaxTicketDetailsBytes bytes, and none of the forbidden characters except
// tab, line feed, and carriage return directly before a line feed.
func ValidTicketBody(s string) bool {
	if len(s) < 1 || len(s) > MaxTicketDetailsBytes || !utf8.ValidString(s) {
		return false
	}
	for i, r := range s {
		switch {
		case r == '\t' || r == '\n':
		case r == '\r':
			if i+1 >= len(s) || s[i+1] != '\n' {
				return false
			}
		case inRanges(r, ticketForbidden):
			return false
		}
	}
	return true
}

// ValidTicketDetails is ValidTicketBody for the optional details of a ticket
// request: empty means "no first message".
func ValidTicketDetails(s string) bool {
	return s == "" || ValidTicketBody(s)
}

// signingInput binds the signature to the device, method, path, time and
// exact body. deviceID is empty for enrolment, where the device has no ID
// yet and the signature only proves possession of the new key.
func signingInput(deviceID, method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("cyreva-v1\n" + deviceID + "\n" + method + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:]))
}

// Sign returns the timestamp and signature headers for a request.
func Sign(key ed25519.PrivateKey, deviceID, method, path string, body []byte, now time.Time) (timestamp, signature string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	sig := ed25519.Sign(key, signingInput(deviceID, method, path, timestamp, body))
	return timestamp, base64.StdEncoding.EncodeToString(sig)
}

var (
	ErrBadTimestamp = errors.New("timestamp missing or malformed")
	ErrClockSkew    = errors.New("timestamp outside allowed window")
	ErrBadSignature = errors.New("signature invalid")
)

// Verify checks a request signature and that its timestamp is recent.
func Verify(pub ed25519.PublicKey, deviceID, method, path, timestamp, signature string, body []byte, now time.Time) error {
	secs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrBadTimestamp
	}
	skew := now.Sub(time.Unix(secs, 0))
	if skew > MaxClockSkew || skew < -MaxClockSkew {
		return ErrClockSkew
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, signingInput(deviceID, method, path, timestamp, body), sig) {
		return ErrBadSignature
	}
	return nil
}
