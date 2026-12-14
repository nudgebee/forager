package signing

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// maxTimestampSkew is the maximum allowed difference between signed_at and current time.
	maxTimestampSkew = 5 * time.Minute

	// maxNonces is the maximum number of nonces to track for replay prevention.
	maxNonces = 10000
)

// Verifier validates Ed25519 signatures on relay messages.
// If no public key is configured, verification is skipped with a warning log.
//
// Several keys may be configured so a relay key can be rotated without an
// outage: add the new public key here, switch the relay to the new private
// key, then remove the old one. A message that names its key_id is checked
// against that key; one that does not is checked against every key.
type Verifier struct {
	keys    []verifierKey
	enabled bool
	logger  *slog.Logger

	// requireFull refuses messages without a full signature (see VerifyMessage).
	requireFull   bool
	warnUncovered sync.Once

	// Replay prevention: track recently seen nonces.
	seenNonces map[string]time.Time
	nonceMu    sync.Mutex
}

type verifierKey struct {
	id  string
	pub ed25519.PublicKey
}

// PublicKeyEntry is one configured verification key. KeyID may be empty; the
// key is then tried for any message.
type PublicKeyEntry struct {
	KeyID string
	Key   string
}

// SignatureEnvelope contains the signature metadata embedded in signed messages.
// The signature covers `signed_payload` — a canonical JSON string of the
// security-critical fields. This design allows intermediaries (like the relay)
// to add metadata (request_id, timestamps) without breaking signatures.
type SignatureEnvelope struct {
	SignedPayload string `json:"signed_payload"` // canonical JSON of signed fields
	Signature     string `json:"signature"`      // base64 Ed25519 signature over signed_payload
	SignedAt      string `json:"signed_at"`      // RFC3339 timestamp
	Nonce         string `json:"nonce"`          // unique ID for replay prevention
	KeyID         string `json:"key_id,omitempty"`
}

// NewVerifier creates a signature verifier with one key.
// Accepts either PEM-encoded PKIX or base64-encoded raw public key (32 bytes).
// If publicKeyStr is empty, the verifier operates in warn-only mode (no enforcement).
func NewVerifier(publicKeyStr string, logger *slog.Logger) (*Verifier, error) {
	if publicKeyStr == "" {
		return NewVerifierWithKeys(nil, logger)
	}
	return NewVerifierWithKeys([]PublicKeyEntry{{Key: publicKeyStr}}, logger)
}

// NewVerifierWithKeys creates a verifier that accepts any of the given keys.
// With no keys it operates in warn-only mode (no enforcement).
func NewVerifierWithKeys(entries []PublicKeyEntry, logger *slog.Logger) (*Verifier, error) {
	v := &Verifier{
		logger:     logger,
		seenNonces: make(map[string]time.Time),
	}

	for _, e := range entries {
		if strings.TrimSpace(e.Key) == "" {
			continue
		}
		pubKey, err := ParsePublicKey(e.Key)
		if err != nil {
			if e.KeyID != "" {
				return nil, fmt.Errorf("invalid signing public key %q: %w", e.KeyID, err)
			}
			return nil, fmt.Errorf("invalid signing_public_key: %w", err)
		}
		v.keys = append(v.keys, verifierKey{id: e.KeyID, pub: pubKey})
	}

	if len(v.keys) == 0 {
		v.enabled = false
		logger.Warn("message signing verification disabled: no signing_public_key configured")
		return v, nil
	}

	v.enabled = true
	logger.Info("message signing verification enabled", "keys", len(v.keys))
	return v, nil
}

// ParsePublicKey tries OpenSSH authorized_keys format, PEM (PKIX), then raw base64.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)

	// Try OpenSSH format (ssh-ed25519 AAAA... comment)
	if strings.HasPrefix(s, "ssh-ed25519 ") {
		pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("OpenSSH public key parse failed: %w", err)
		}
		cryptoPub, ok := pubKey.(ssh.CryptoPublicKey)
		if !ok {
			return nil, fmt.Errorf("OpenSSH key does not implement CryptoPublicKey")
		}
		edKey, ok := cryptoPub.CryptoPublicKey().(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("OpenSSH key is not Ed25519")
		}
		return edKey, nil
	}

	// Try PEM
	block, _ := pem.Decode([]byte(s))
	if block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PEM parse failed: %w", err)
		}
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PEM key is not Ed25519")
		}
		return edKey, nil
	}

	// Try raw base64
	keyBytes, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected %d bytes, got %d", ed25519.PublicKeySize, len(keyBytes))
	}
	return ed25519.PublicKey(keyBytes), nil
}

// Enabled returns true if signature verification is active.
// Enabled is nil-safe: a nil verifier verifies nothing.
func (v *Verifier) Enabled() bool {
	return v != nil && v.enabled
}

// Verify checks the Ed25519 signature on a message.
//
// The message must contain a SignatureEnvelope with:
//   - signed_payload: canonical JSON of the security-critical fields
//   - signature: Ed25519 signature over signed_payload bytes
//   - signed_at: timestamp within ±5 minutes
//   - nonce: unique value (not previously seen)
//
// The verifier also checks that the signed_payload content matches the
// actual message fields to prevent payload substitution attacks.
//
// It says nothing about fields signed_payload leaves out; VerifyMessage decides
// what may run.
//
// Returns nil if verification passes or is disabled (warn-only mode).
func (v *Verifier) Verify(msg []byte) error {
	if !v.enabled {
		var env SignatureEnvelope
		if err := json.Unmarshal(msg, &env); err == nil && env.Signature != "" {
			v.logger.Debug("signature present but verification disabled, skipping")
		} else {
			v.logger.Warn("unsigned message received, verification disabled — accepting",
				"hint", "configure signing_public_key to enforce signature verification")
		}
		return nil
	}

	var env SignatureEnvelope
	if err := json.Unmarshal(msg, &env); err != nil {
		return fmt.Errorf("signature verification failed: cannot parse envelope: %w", err)
	}

	if env.Signature == "" {
		return fmt.Errorf("signature verification failed: missing signature field")
	}
	if env.SignedPayload == "" {
		return fmt.Errorf("signature verification failed: missing signed_payload field")
	}
	if env.SignedAt == "" {
		return fmt.Errorf("signature verification failed: missing signed_at field")
	}
	if env.Nonce == "" {
		return fmt.Errorf("signature verification failed: missing nonce field")
	}

	// Verify the Ed25519 signature over the signed_payload string
	if err := v.checkSignature([]byte(env.SignedPayload), env.Signature, env.SignedAt, env.KeyID); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	// Verify signed_payload matches actual message fields (anti-substitution)
	if err := v.verifyPayloadMatchesMessage(env.SignedPayload, msg); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	// Atomically check and record nonce after successful signature verification (anti-replay)
	if v.checkAndRecordNonce(env.Nonce) {
		return fmt.Errorf("signature verification failed: nonce %s already seen (replay attack)", env.Nonce)
	}

	return nil
}

// checkSignature checks that signedAt is recent and that sigB64 is a signature
// over signed by the key keyID names, or by any key when it names none we have.
func (v *Verifier) checkSignature(signed []byte, sigB64, signedAt, keyID string) error {
	at, err := time.Parse(time.RFC3339, signedAt)
	if err != nil {
		return fmt.Errorf("invalid signed_at format: %w", err)
	}
	// Compared with bounds, not as an absolute difference: time.Since saturates
	// for a date centuries away, and negating that overflows to a "small" value.
	if now := time.Now(); at.Before(now.Add(-maxTimestampSkew)) || at.After(now.Add(maxTimestampSkew)) {
		return fmt.Errorf("signed_at %s is outside allowed window (±%s)", signedAt, maxTimestampSkew)
	}

	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}
	if !v.signatureValid(keyID, signed, sig) {
		return fmt.Errorf("invalid signature")
	}
	return nil
}

// signatureValid reports whether sig over payload checks out against the
// configured keys. A key_id we recognise narrows the check to that key; an
// unknown or empty key_id falls back to every key, so a relay that does not
// name its key, or names one we only know without an id, still verifies.
func (v *Verifier) signatureValid(keyID string, payload, sig []byte) bool {
	if keyID != "" {
		for _, k := range v.keys {
			if k.id == keyID {
				return ed25519.Verify(k.pub, payload, sig)
			}
		}
	}
	for _, k := range v.keys {
		if ed25519.Verify(k.pub, payload, sig) {
			return true
		}
	}
	return false
}

// verifyPayloadMatchesMessage checks that the fields in signed_payload actually
// match the corresponding fields in the full message. This prevents an attacker
// from signing one payload but embedding it in a message with different fields.
func (v *Verifier) verifyPayloadMatchesMessage(signedPayload string, msg []byte) error {
	var payloadFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(signedPayload), &payloadFields); err != nil {
		return fmt.Errorf("signed_payload is not valid JSON: %w", err)
	}

	var msgFields map[string]json.RawMessage
	if err := json.Unmarshal(msg, &msgFields); err != nil {
		return fmt.Errorf("message is not valid JSON: %w", err)
	}

	// Every field in signed_payload must exist in the message with the same value
	for key, payloadVal := range payloadFields {
		msgVal, ok := msgFields[key]
		if !ok {
			return fmt.Errorf("signed field %q not found in message", key)
		}

		// Compare canonical JSON representations
		payloadCanonical, err := canonicalJSON(payloadVal)
		if err != nil {
			return fmt.Errorf("invalid JSON in signed field %q: %w", key, err)
		}
		msgCanonical, err := canonicalJSON(msgVal)
		if err != nil {
			return fmt.Errorf("invalid JSON in message field %q: %w", key, err)
		}
		if string(payloadCanonical) != string(msgCanonical) {
			return fmt.Errorf("signed field %q does not match message (payload substitution)", key)
		}
	}

	return nil
}

// canonicalJSON re-marshals a JSON value to produce a deterministic representation.
func canonicalJSON(raw json.RawMessage) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (v *Verifier) checkAndRecordNonce(nonce string) bool {
	v.nonceMu.Lock()
	defer v.nonceMu.Unlock()

	if _, seen := v.seenNonces[nonce]; seen {
		return true
	}

	v.seenNonces[nonce] = time.Now()

	// Evict old nonces if map is too large (rate-limited to once every 100 additions)
	if len(v.seenNonces) > maxNonces && len(v.seenNonces)%100 == 0 {
		cutoff := time.Now().Add(-maxTimestampSkew * 2)
		for n, t := range v.seenNonces {
			if t.Before(cutoff) {
				delete(v.seenNonces, n)
			}
		}
	}
	return false
}
