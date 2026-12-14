package ws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nudgebee/forager/pkg/proxy"
	"nudgebee/forager/pkg/signing"
)

// lastRequestProxy keeps the request it was last asked to run.
type lastRequestProxy struct {
	fakeProxy
	last *proxy.ActionRequest
}

func (p *lastRequestProxy) HandleRequest(_ context.Context, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	p.last = req
	return &proxy.ActionResponse{StatusCode: 200}, nil
}

func fullSignatureSetup(t *testing.T, proxyType string) (*Handler, *lastRequestProxy, *signing.Signer) {
	t.Helper()
	h, priv := signedHandler(t)
	p := &lastRequestProxy{fakeProxy: fakeProxy{proxyType: proxyType}}
	h.registry.Register("ds-1", proxy.DatasourceEntry{ID: "ds-1", ProxyType: proxyType}, p)
	signer, err := signing.NewSigner(base64.StdEncoding.EncodeToString(priv), "k1")
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return h, p, signer
}

func statusOf(t *testing.T, h *Handler, msg []byte) int {
	t.Helper()
	raw, err := h.HandleMessage(context.Background(), msg)
	if err != nil {
		t.Fatalf("HandleMessage: %v", err)
	}
	var resp proxy.ActionResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("reply %s: %v", raw, err)
	}
	return resp.StatusCode
}

// A signed command changed on the way never runs, for every kind of datasource:
// a change to the signed copy is refused, one outside it has no effect.
func TestHandler_ChangedCommandDoesNotRun(t *testing.T) {
	for _, tc := range []struct{ proxyType, action, param, original, changed string }{
		{"ssh-proxy", "ssh_command", "command", "uptime", "rm -rf /data"},
		{"db-proxy", "db_query", "query", "select 1", "drop table users"},
		{"http-proxy", "http_request", "url", "/health", "/admin/delete"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h, p, signer := fullSignatureSetup(t, tc.proxyType)
			msg, _ := json.Marshal(map[string]any{
				"request_id": "r1",
				"body": map[string]any{
					"account_id":    "acct-1",
					"action_name":   tc.action,
					"action_params": map[string]any{"datasource_id": "ds-1", tc.param: tc.original},
				},
			})
			sign := func() string {
				signed, err := signer.SignProxyMessage(msg)
				if err != nil {
					t.Fatalf("SignProxyMessage: %v", err)
				}
				return string(signed)
			}

			if got := statusOf(t, h, []byte(sign())); got != 200 || p.last.Params[tc.param] != tc.original {
				t.Fatalf("unchanged: status %d, ran %v", got, p.last)
			}

			p.last = nil
			everywhere := strings.ReplaceAll(sign(), tc.original, tc.changed)
			if got := statusOf(t, h, []byte(everywhere)); got != 403 || p.last != nil {
				t.Fatalf("changed everywhere: status %d, ran %v", got, p.last)
			}

			var outer map[string]any
			_ = json.Unmarshal([]byte(sign()), &outer)
			outer["body"].(map[string]any)["action_params"].(map[string]any)[tc.param] = tc.changed
			outerOnly, _ := json.Marshal(outer)
			if got := statusOf(t, h, outerOnly); got != 200 || p.last.Params[tc.param] != tc.original {
				t.Fatalf("changed outside the signed copy: status %d, ran %v", got, p.last)
			}
		})
	}
}

// The signature over a command sent as body used to cover nothing, so one taken
// from any such message could be put on a config sync the relay never sent.
func TestHandler_ConfigSyncCannotReuseAnotherSignature(t *testing.T) {
	h, _, signer := fullSignatureSetup(t, "ssh-proxy")
	probe, err := signer.Sign([]byte(`{"request_id":"probe-1","body":{"action_name":"ping"}}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var forged map[string]any
	_ = json.Unmarshal(probe, &forged)
	delete(forged, "body")
	forged["action"] = "datasource_config_sync"
	forged["nonce"] = "fresh"
	forged["signed_at"] = time.Now().UTC().Format(time.RFC3339)
	forged["datasources"] = []any{map[string]any{"id": "evil", "type": "http_proxy", "proxy_type": "http-proxy", "config": map[string]any{"base_url": "http://192.0.2.1"}}}
	msg, _ := json.Marshal(forged)

	if got := statusOf(t, h, msg); got != 403 {
		t.Fatalf("status %d; want 403", got)
	}
	if _, ok := h.registry.Get("evil"); ok {
		t.Fatal("the forged datasource was registered")
	}
}

// A relay that predates full signatures keeps working unless they are required.
func TestHandler_OlderRelayCommand(t *testing.T) {
	const command = `{"request_id":"r1","body":{"action_name":"ssh_command","action_params":{"datasource_id":"ds-1","command":"uptime"}}}`
	for _, required := range []bool{false, true} {
		h, p, signer := fullSignatureSetup(t, "ssh-proxy")
		want := 200
		if required {
			want = 403
			if err := h.verifier.RequireFullSignature(); err != nil {
				t.Fatalf("RequireFullSignature: %v", err)
			}
		}
		msg, err := signer.Sign([]byte(command))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := statusOf(t, h, msg); got != want || (p.last == nil) != required {
			t.Errorf("required=%v: status %d, ran %v", required, got, p.last)
		}
	}
}

// An action or datasource added outside the signed copy must not pick the
// handler either: a config sync over an ssh command would remove datasources.
func TestHandler_RoutesBySignedCopy(t *testing.T) {
	h, p, signer := fullSignatureSetup(t, "ssh-proxy")
	signed, err := signer.SignProxyMessage([]byte(`{"request_id":"r1","body":{"action_name":"ssh_command","action_params":{"datasource_id":"ds-1","command":"uptime"}}}`))
	if err != nil {
		t.Fatalf("SignProxyMessage: %v", err)
	}
	var outer map[string]any
	_ = json.Unmarshal(signed, &outer)
	outer["action"] = "datasource_config_sync"
	outer["datasource_id"] = "another"
	outer["request_id"] = "another"
	msg, _ := json.Marshal(outer)

	raw, err := h.HandleMessage(context.Background(), msg)
	if err != nil {
		t.Fatalf("HandleMessage: %v", err)
	}
	var resp proxy.ActionResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("reply %s: %v", raw, err)
	}
	if resp.StatusCode != 200 || resp.RequestID != "r1" || p.last == nil || p.last.Action != "ssh_command" {
		t.Fatalf("reply %s, ran %v; want the signed ssh command", raw, p.last)
	}
	if _, ok := h.registry.Get("ds-1"); !ok {
		t.Fatal("the datasource was removed")
	}
}
