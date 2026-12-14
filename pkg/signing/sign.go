package signing

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// Signer signs messages with an Ed25519 private key.
// This is intended for use by the API server, not the forager agent.
// Included here so both sides share the same canonical payload logic.
type Signer struct {
	privateKey ed25519.PrivateKey
	keyID      string
}

// NewSigner creates a message signer from an Ed25519 private key.
// Accepts OpenSSH PEM (ssh-keygen output), PKCS8 PEM, or base64-encoded raw key.
func NewSigner(privateKeyStr, keyID string) (*Signer, error) {
	privKey, err := parsePrivateKey(privateKeyStr)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}

	return &Signer{
		privateKey: privKey,
		keyID:      keyID,
	}, nil
}

// parsePrivateKey tries OpenSSH PEM, PKCS8 PEM, then raw base64.
func parsePrivateKey(s string) (ed25519.PrivateKey, error) {
	s = strings.TrimSpace(s)

	// Try PEM formats
	block, _ := pem.Decode([]byte(s))
	if block != nil {
		// OpenSSH format (ssh-keygen output)
		if block.Type == "OPENSSH PRIVATE KEY" {
			rawKey, err := ssh.ParseRawPrivateKey([]byte(s))
			if err != nil {
				return nil, fmt.Errorf("OpenSSH parse failed: %w", err)
			}
			edKey, ok := rawKey.(*ed25519.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("OpenSSH key is not Ed25519")
			}
			return *edKey, nil
		}

		// PKCS8 format
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PEM parse failed: %w", err)
		}
		edKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PEM key is not Ed25519")
		}
		return edKey, nil
	}

	// Raw base64
	keyBytes, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}

	if len(keyBytes) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(keyBytes), nil
	}
	if len(keyBytes) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(keyBytes), nil
	}

	return nil, fmt.Errorf("invalid key size: expected %d or %d bytes, got %d",
		ed25519.SeedSize, ed25519.PrivateKeySize, len(keyBytes))
}

// SigningFields defines which message fields to include in the signed payload.
// These are the security-critical fields that must not be tampered with.
var SigningFields = map[string][]string{
	// Config sync: what datasources are being configured
	"datasource_config_sync": {"action", "account_id", "datasources"},

	// Action requests (new format): what action on which datasource with what params
	"db_query":    {"action", "datasource_id", "params"},
	"db_execute":  {"action", "datasource_id", "params"},
	"db_metadata": {"action", "datasource_id", "params"},

	"ssh_command":  {"action", "datasource_id", "params"},
	"ssh_upload":   {"action", "datasource_id", "params"},
	"ssh_download": {"action", "datasource_id", "params"},
	"ssh_list_dir": {"action", "datasource_id", "params"},

	"http_request": {"action", "datasource_id", "method", "url", "header", "body"},

	"mcp_request":   {"action", "datasource_id", "params"},
	"redis_command": {"action", "datasource_id", "params"},

	"mongo_query":     {"action", "datasource_id", "params"},
	"mongo_aggregate": {"action", "datasource_id", "params"},
}

// DefaultSigningFields is used when the action is not in SigningFields.
var DefaultSigningFields = []string{"action", "datasource_id", "params"}

// Sign adds signature metadata to a JSON message.
//
// It extracts the security-critical fields (based on the action), creates a
// canonical signed_payload, signs it, and adds {signed_payload, signature,
// signed_at, nonce, key_id} to the message.
//
// The relay can add metadata (request_id, timestamps) without breaking the signature.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(msg, &raw); err != nil {
		return nil, fmt.Errorf("sign: invalid JSON input: %w", err)
	}

	// Determine which fields to sign based on action
	var action string
	if actionRaw, ok := raw["action"]; ok {
		_ = json.Unmarshal(actionRaw, &action)
	}
	// For legacy format, try body.action_name
	if action == "" {
		if bodyRaw, ok := raw["body"]; ok {
			var body map[string]json.RawMessage
			if json.Unmarshal(bodyRaw, &body) == nil {
				if actionNameRaw, ok := body["action_name"]; ok {
					_ = json.Unmarshal(actionNameRaw, &action)
				}
			}
		}
	}

	fields := DefaultSigningFields
	if f, ok := SigningFields[action]; ok {
		fields = f
	}

	// Extract the fields to sign
	signPayload := make(map[string]json.RawMessage)
	for _, field := range fields {
		if val, ok := raw[field]; ok {
			signPayload[field] = val
		}
	}

	// Create canonical signed_payload JSON
	signedPayloadBytes, err := json.Marshal(signPayload)
	if err != nil {
		return nil, fmt.Errorf("sign: marshal signed payload: %w", err)
	}
	signedPayloadStr := string(signedPayloadBytes)

	// Sign the canonical payload
	sig := ed25519.Sign(s.privateKey, signedPayloadBytes)

	// Add signature metadata to the message
	raw["signed_payload"], _ = json.Marshal(signedPayloadStr)
	raw["signature"], _ = json.Marshal(base64.StdEncoding.EncodeToString(sig))
	raw["signed_at"], _ = json.Marshal(time.Now().UTC().Format(time.RFC3339))
	raw["nonce"], _ = json.Marshal(uuid.NewString())
	if s.keyID != "" {
		raw["key_id"], _ = json.Marshal(s.keyID)
	}

	return json.Marshal(raw)
}

// SignProxyMessage signs a message the way the relay does for this agent: Sign's
// fields plus a full signature over the exact message.
func (s *Signer) SignProxyMessage(msg []byte) ([]byte, error) {
	signed, err := s.Sign(msg)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(signed, &raw); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	sig := fullSignature{
		SignedPayload: string(msg),
		SignedAt:      time.Now().UTC().Format(time.RFC3339),
		Nonce:         uuid.NewString(),
		KeyID:         s.keyID,
	}
	sig.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(s.privateKey, fullSignatureMessage(kindProxy, sig.SignedAt, sig.Nonce, msg)))
	fields, err := json.Marshal(sig)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if err := json.Unmarshal(fields, &raw); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return json.Marshal(raw)
}

// GenerateKeypair creates a new Ed25519 keypair and returns base64-encoded strings.
func GenerateKeypair() (publicKeyB64, privateKeyB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}
