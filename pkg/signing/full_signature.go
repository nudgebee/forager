package signing

import (
	"encoding/json"
	"errors"
	"fmt"
)

// kindProxy names messages to this agent in a full signature. It is part of the
// signed bytes, so a signature the relay made for another kind of agent never
// verifies here.
const kindProxy = "proxy"

// fullSignatureMessage is the byte string a full signature covers. It must match
// V2Message in the relay's signing package.
func fullSignatureMessage(kind, signedAt, nonce string, payload []byte) []byte {
	return append([]byte("nb-relay-sig-v2\n"+kind+"\n"+signedAt+"\n"+nonce+"\n"), payload...)
}

// fullSignature is the relay's signature over a whole message: SignedPayload is
// the exact message it signed, and the signature also covers SignedAt and Nonce.
type fullSignature struct {
	SignedPayload string `json:"relay_signed_payload"`
	Signature     string `json:"relay_signature_v2"`
	SignedAt      string `json:"relay_signed_at"`
	Nonce         string `json:"relay_nonce"`
	KeyID         string `json:"relay_key_id"`
}

// RequireFullSignature makes VerifyMessage refuse a message without a valid full
// signature. It is an error when there is no key to check one with.
func (v *Verifier) RequireFullSignature() error {
	if !v.Enabled() {
		return errors.New("require_full_signature needs signing_public_key or signing_public_keys")
	}
	v.requireFull = true
	return nil
}

// VerifyMessage checks msg's signature and returns the message to run. Callers
// must run the returned message, never msg: with a full signature it is the copy
// the relay signed, so nothing else in msg can change what runs.
//
// A message without a full signature comes from a relay that predates it, or had
// it removed on the way. It is refused when RequireFullSignature is set, and
// otherwise checked as before (see Verify and signedFieldsOnly).
//
// With no key configured nothing is checked and msg itself is returned.
func (v *Verifier) VerifyMessage(msg []byte) ([]byte, error) {
	if !v.Enabled() {
		return msg, v.Verify(msg)
	}

	var sig fullSignature
	if err := json.Unmarshal(msg, &sig); err != nil {
		return nil, fmt.Errorf("signature verification failed: cannot parse full signature: %w", err)
	}
	if sig.Signature != "" || sig.SignedPayload != "" {
		if err := v.verifyFullSignature(sig); err != nil {
			return nil, fmt.Errorf("signature verification failed: %w", err)
		}
		return []byte(sig.SignedPayload), nil
	}
	if v.requireFull {
		return nil, errors.New("signature verification failed: the signature does not cover the whole message, and require_full_signature is on")
	}

	if err := v.Verify(msg); err != nil {
		return nil, err
	}
	run, err := v.signedFieldsOnly(msg)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	return run, nil
}

func (v *Verifier) verifyFullSignature(sig fullSignature) error {
	switch {
	case sig.Signature == "":
		return errors.New("missing relay_signature_v2 field")
	case sig.SignedPayload == "":
		return errors.New("missing relay_signed_payload field")
	case sig.SignedAt == "":
		return errors.New("missing relay_signed_at field")
	case sig.Nonce == "":
		return errors.New("missing relay_nonce field")
	}
	signed := fullSignatureMessage(kindProxy, sig.SignedAt, sig.Nonce, []byte(sig.SignedPayload))
	if err := v.checkSignature(signed, sig.Signature, sig.SignedAt, sig.KeyID); err != nil {
		return err
	}
	if v.checkAndRecordNonce(sig.Nonce) {
		return fmt.Errorf("nonce %s already seen (replay attack)", sig.Nonce)
	}
	return nil
}

// signedFieldsOnly returns what may run of a message that passed Verify but has
// no full signature. That signature covers named top-level fields, so:
//
//   - A message with a top-level action is rebuilt from its signed fields, and
//     refused if the action is not one of them. Verify alone would accept any
//     added field, and a signature over no fields at all for any action.
//   - A command sent as `body`, or a plain HTTP request, has no signed fields.
//     It is returned as it came: refusing it would cut off every command from a
//     relay that predates full signatures. RequireFullSignature refuses it.
func (v *Verifier) signedFieldsOnly(msg []byte) ([]byte, error) {
	var outer struct {
		Action        string          `json:"action"`
		RequestID     string          `json:"request_id"`
		Datasource    json.RawMessage `json:"datasource"`
		SignedPayload string          `json:"signed_payload"`
	}
	if err := json.Unmarshal(msg, &outer); err != nil {
		return nil, fmt.Errorf("cannot parse message: %w", err)
	}
	if outer.Action == "" {
		v.warnUncovered.Do(func() {
			v.logger.Warn("running a command its signature does not cover: the relay predates full signatures, or they were removed on the way (logged once)",
				"hint", "if the relay is up to date, set require_full_signature to refuse such commands")
		})
		return msg, nil
	}

	var signed map[string]json.RawMessage
	if err := json.Unmarshal([]byte(outer.SignedPayload), &signed); err != nil {
		return nil, fmt.Errorf("signed_payload is not valid JSON: %w", err)
	}
	var action string
	if err := json.Unmarshal(signed["action"], &action); err != nil || action == "" {
		return nil, fmt.Errorf("the signature does not cover action %q", outer.Action)
	}

	// Only pairs the reply with its caller, and no signature covers it.
	requestID, err := json.Marshal(outer.RequestID)
	if err != nil {
		return nil, err
	}
	signed["request_id"] = requestID
	// Relays that predate full signatures leave the tested datasource unsigned.
	if action == "test_datasource_config" && len(outer.Datasource) > 0 {
		signed["datasource"] = outer.Datasource
	}
	return json.Marshal(signed)
}
