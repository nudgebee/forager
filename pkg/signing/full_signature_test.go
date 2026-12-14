package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Shared cross-repo vector — MUST stay byte-identical to the one in the relay's
// pkg/signing/signer_proxy_test.go.
const (
	vectorSeedB64  = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	vectorSignedAt = "2026-01-01T00:00:00Z"
	vectorNonce    = "vector-nonce-1"
	vectorMessage  = `{"request_id":"r1","body":{"account_id":"acct-1","action_name":"ssh_command","action_params":{"datasource_id":"ds-1","command":"uptime"}}}`
	vectorSigB64   = "jUleeo2GntdgMn2cwKL8rduHeP308Y7KeRy7Qa+wlQZH3MVY9x+ws9WHBzpHn2jMN9kSVapvnN4ccYddGeKwCQ=="
)

func TestFullSignature_SharedVector(t *testing.T) {
	seed, _ := base64.StdEncoding.DecodeString(vectorSeedB64)
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), fullSignatureMessage(kindProxy, vectorSignedAt, vectorNonce, []byte(vectorMessage)))
	if got := base64.StdEncoding.EncodeToString(sig); got != vectorSigB64 {
		t.Fatalf("full signature drift:\n got %s\nwant %s", got, vectorSigB64)
	}
}

func newTestVerifier(t *testing.T) (*Verifier, *Signer, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := generateTestKeypair()
	v, err := NewVerifier(base64.StdEncoding.EncodeToString(pub), testLogger())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v, testSigner(t, priv), priv
}

// edit decodes a signed message, applies change and encodes it again.
func edit(t *testing.T, msg []byte, change func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	change(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return out
}

func withoutFullSignature(m map[string]any) {
	for k := range m {
		if strings.HasPrefix(k, "relay_") {
			delete(m, k)
		}
	}
}

// Whatever is changed outside the signed copy, the signed copy is what runs.
func TestVerifyMessage_ReturnsTheSignedCopy(t *testing.T) {
	v, s, _ := newTestVerifier(t)
	signed, err := s.SignProxyMessage([]byte(vectorMessage))
	if err != nil {
		t.Fatalf("SignProxyMessage: %v", err)
	}
	changed := edit(t, signed, func(m map[string]any) {
		m["action"] = "datasource_config_sync"
		m["datasources"] = []any{map[string]any{"id": "evil"}}
		m["body"] = map[string]any{"action_name": "ssh_command", "action_params": map[string]any{"command": "rm -rf /data"}}
		m["relay_timeout_ms"] = 1000
	})
	run, err := v.VerifyMessage(changed)
	if err != nil {
		t.Fatalf("VerifyMessage: %v", err)
	}
	if string(run) != vectorMessage {
		t.Fatalf("message to run = %s; want exactly what was signed", run)
	}
}

func TestVerifyMessage_RefusesABrokenFullSignature(t *testing.T) {
	v, s, priv := newTestVerifier(t)
	_, strangerKey := generateTestKeypair()
	// resign replaces the full signature with one over the given kind and time.
	resign := func(key ed25519.PrivateKey, kind, signedAt string) func(m map[string]any) {
		return func(m map[string]any) {
			m["relay_signed_at"] = signedAt
			m["relay_signature_v2"] = base64.StdEncoding.EncodeToString(ed25519.Sign(key,
				fullSignatureMessage(kind, signedAt, m["relay_nonce"].(string), []byte(m["relay_signed_payload"].(string)))))
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)

	for name, change := range map[string]func(m map[string]any){
		"changed command": func(m map[string]any) {
			m["relay_signed_payload"] = strings.Replace(m["relay_signed_payload"].(string), "uptime", "rm -rf /data", 1)
		},
		"new nonce":                func(m map[string]any) { m["relay_nonce"] = "another" },
		"new time":                 func(m map[string]any) { m["relay_signed_at"] = time.Now().Add(time.Minute).UTC().Format(time.RFC3339) },
		"only the signature left":  func(m map[string]any) { delete(m, "relay_signed_payload") },
		"only the payload left":    func(m map[string]any) { delete(m, "relay_signature_v2") },
		"no time":                  func(m map[string]any) { delete(m, "relay_signed_at") },
		"no nonce":                 func(m map[string]any) { delete(m, "relay_nonce") },
		"not a string":             func(m map[string]any) { m["relay_signature_v2"] = 1 },
		"another key":              resign(strangerKey, kindProxy, now),
		"made for a cluster agent": resign(priv, "body", now),
		"signed an hour ago":       resign(priv, kindProxy, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)),
		"signed centuries ahead":   resign(priv, kindProxy, "9999-01-01T00:00:00Z"),
		"signed centuries ago":     resign(priv, kindProxy, "0001-01-01T00:00:00Z"),
	} {
		t.Run(name, func(t *testing.T) {
			signed, err := s.SignProxyMessage([]byte(vectorMessage))
			if err != nil {
				t.Fatalf("SignProxyMessage: %v", err)
			}
			if run, err := v.VerifyMessage(edit(t, signed, change)); err == nil {
				t.Fatalf("accepted, would run %s", run)
			}
		})
	}
}

func TestVerifyMessage_RefusesAReplay(t *testing.T) {
	v, s, _ := newTestVerifier(t)
	signed, err := s.SignProxyMessage([]byte(vectorMessage))
	if err != nil {
		t.Fatalf("SignProxyMessage: %v", err)
	}
	if _, err := v.VerifyMessage(signed); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	if _, err := v.VerifyMessage(signed); err == nil {
		t.Fatal("the same message was accepted twice")
	}
}

// Messages from a relay that predates full signatures.
func TestVerifyMessage_OlderRelay(t *testing.T) {
	older := func(t *testing.T, s *Signer, msg string) []byte {
		t.Helper()
		signed, err := s.Sign([]byte(msg))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return signed
	}

	t.Run("every message it sends still runs", func(t *testing.T) {
		v, s, _ := newTestVerifier(t)
		for msg, wantRun := range map[string]string{
			`{"action":"datasource_config_sync","request_id":"r1","account_id":"a","datasources":[{"id":"d"}]}`:                         "",
			`{"action":"test_datasource_config","request_id":"r2","datasource":{"type":"postgres"}}`:                                    "",
			`{"action":"resync_inventory","request_id":"r3"}`:                                                                           "",
			`{"action":"http_request","request_id":"r4","datasource_id":"d","method":"GET","url":"/x","header":{"A":["1"]},"body":"b"}`: "",
			`{"action":"db_query","request_id":"r5","datasource_id":"d","params":{"query":"select 1"},"body":{"timestamp":1}}`://
			`{"action":"db_query","request_id":"r5","datasource_id":"d","params":{"query":"select 1"}}`,
		} {
			if wantRun == "" {
				wantRun = msg
			}
			run, err := v.VerifyMessage(older(t, s, msg))
			if err != nil {
				t.Errorf("%s: %v", msg, err)
				continue
			}
			got, _ := canonicalJSON(run)
			want, _ := canonicalJSON([]byte(wantRun))
			if string(got) != string(want) {
				t.Errorf("message to run = %s; want %s", got, want)
			}
		}
		for _, msg := range []string{vectorMessage, `{"method":"GET","url":"/api/health"}`} {
			signed := older(t, s, msg)
			run, err := v.VerifyMessage(signed)
			if err != nil || string(run) != string(signed) {
				t.Errorf("%s: run=%s err=%v", msg, run, err)
			}
		}
	})

	// The relay's signature over no fields is the same every time, so one seen
	// on any command could otherwise be put on any message.
	t.Run("a signature over nothing covers no action", func(t *testing.T) {
		v, s, _ := newTestVerifier(t)
		forged := edit(t, older(t, s, vectorMessage), func(m map[string]any) {
			delete(m, "body")
			m["action"] = "datasource_config_sync"
			m["datasources"] = []any{map[string]any{"id": "evil"}}
		})
		if run, err := v.VerifyMessage(forged); err == nil {
			t.Fatalf("accepted, would run %s", run)
		}
	})

	// Go matches JSON keys in any case and the last one wins, so an added
	// "ACTION" would decide what runs if the whole message were used.
	t.Run("added fields do not run", func(t *testing.T) {
		v, s, _ := newTestVerifier(t)
		signed := string(older(t, s, `{"action":"resync_inventory","request_id":"r1"}`))
		added := strings.TrimSuffix(signed, "}") + `,"ACTION":"datasource_config_sync","datasources":[{"id":"evil"}]}`
		run, err := v.VerifyMessage([]byte(added))
		if err != nil {
			t.Fatalf("VerifyMessage: %v", err)
		}
		if strings.Contains(string(run), "evil") || strings.Contains(string(run), "datasource_config_sync") {
			t.Fatalf("would run an unsigned field: %s", run)
		}
	})
}

func TestRequireFullSignature(t *testing.T) {
	v, s, _ := newTestVerifier(t)
	if err := v.RequireFullSignature(); err != nil {
		t.Fatalf("RequireFullSignature: %v", err)
	}
	for _, msg := range []string{
		vectorMessage,
		`{"action":"datasource_config_sync","request_id":"r1","account_id":"a","datasources":[]}`,
	} {
		signed, err := s.SignProxyMessage([]byte(msg))
		if err != nil {
			t.Fatalf("SignProxyMessage: %v", err)
		}
		if _, err := v.VerifyMessage(signed); err != nil {
			t.Errorf("%s: %v", msg, err)
		}
		if run, err := v.VerifyMessage(edit(t, signed, withoutFullSignature)); err == nil {
			t.Errorf("accepted without a full signature, would run %s", run)
		}
	}
}

// Without a key nothing can be checked, so requiring it must not look as if it
// took effect.
func TestRequireFullSignature_NeedsAKey(t *testing.T) {
	v, err := NewVerifier("", testLogger())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if err := v.RequireFullSignature(); err == nil {
		t.Fatal("expected an error with no signing key configured")
	}
}

func TestVerifyMessage_NoKeyReturnsTheMessage(t *testing.T) {
	v, err := NewVerifier("", testLogger())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	run, err := v.VerifyMessage([]byte(vectorMessage))
	if err != nil || string(run) != vectorMessage {
		t.Fatalf("run=%s err=%v", run, err)
	}
}
