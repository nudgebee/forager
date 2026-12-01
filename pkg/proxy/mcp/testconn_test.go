package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTestConnection(t *testing.T) {
	const result = `{"jsonrpc":"2.0","id":0,"result":{}}`
	const rpcErr = `{"jsonrpc":"2.0","id":0,"error":{"code":-32600,"message":"no"}}`
	reply := func(status int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	// byMethod answers initialize and tools/list differently.
	byMethod := func(initialize, tools http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&rpc)
			if rpc.Method == "tools/list" {
				tools(w, r)
				return
			}
			initialize(w, r)
		}
	}
	const jsonType, sseType = "application/json", "text/event-stream"
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string // "" passes
		auth    bool
	}{
		{name: "json result", handler: reply(200, jsonType, result)},
		{name: "sse result", handler: reply(200, sseType, "event: message\ndata: "+result+"\n\n")},
		{name: "sse without a space after data", handler: reply(200, sseType, "data:"+result+"\n\n")},
		{name: "sse notification before the result", handler: reply(200, sseType,
			"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\ndata: "+result+"\n\n")},
		{name: "wrong key 401", handler: reply(401, jsonType, ""), wantErr: "rejected the credentials (HTTP 401)", auth: true},
		{name: "wrong key 403", handler: reply(403, jsonType, ""), wantErr: "rejected the credentials (HTTP 403)", auth: true},
		{name: "server error", handler: reply(502, "text/html", "bad gateway"), wantErr: "HTTP 502"},
		{name: "a web page", handler: reply(200, "text/html", "<html>login</html>"), wantErr: "not an MCP server"},
		{name: "json that is not JSON-RPC", handler: reply(200, jsonType, `{"status":"ok"}`), wantErr: "not an MCP server"},
		{name: "JSON-RPC error for everything", handler: reply(200, jsonType, rpcErr), wantErr: "error -32600: no"},
		{name: "JSON-RPC error on initialize, lists tools", handler: byMethod(reply(200, jsonType, rpcErr), reply(200, jsonType, result))},
		{name: "empty reply to initialize, lists tools", handler: byMethod(reply(202, jsonType, ""), reply(200, jsonType, result))},
		{name: "refuses initialize, lists tools", handler: byMethod(reply(400, jsonType, ""), reply(200, jsonType, result))},
		{name: "refuses initialize, wrong key on tools", handler: byMethod(reply(405, jsonType, ""), reply(401, jsonType, "")), wantErr: "HTTP 401", auth: true},
		{name: "404 for everything", handler: byMethod(reply(404, "text/plain", ""), reply(404, "text/plain", "")), wantErr: "initialize: MCP server returned HTTP 404; tools/list: MCP server returned HTTP 404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			err := testConnection(t, srv.URL)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("want pass, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want %q, got %v", tt.wantErr, err)
			}
			var authErr *AuthError
			if errors.As(err, &authErr) != tt.auth {
				t.Fatalf("credential error = %v, want %v", !tt.auth, tt.auth)
			}
		})
	}
}

func testConnection(t *testing.T, url string) error {
	t.Helper()
	p := New(slog.New(slog.DiscardHandler))
	if err := p.Configure(map[string]any{"url": url}, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tested, err := p.TestConnection(ctx)
	if !tested {
		t.Fatal("an http server must be contacted")
	}
	return err
}

func TestTestConnection_NothingListens(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if err := testConnection(t, url); err == nil {
		t.Fatal("a dead address must fail the test")
	}
}

// The session a test opens is ended, so testing does not leave one behind.
func TestTestConnection_EndsItsSession(t *testing.T) {
	ended := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			ended <- r.Header.Get("Mcp-Session-Id")
			return
		}
		w.Header().Set("Mcp-Session-Id", "s-1")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":0,"result":{}}`)
	}))
	defer srv.Close()
	if err := testConnection(t, srv.URL); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-ended:
		if id != "s-1" {
			t.Fatalf("ended %q", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not ended")
	}
}

// A stdio server is not started for a test, and the test says so.
func TestTestConnection_StdioIsNotTested(t *testing.T) {
	p := New(slog.New(slog.DiscardHandler))
	if err := p.Configure(map[string]any{"transport": "stdio", "command": "true"}, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if tested, err := p.TestConnection(context.Background()); tested || err != nil {
		t.Fatalf("tested=%v err=%v", tested, err)
	}
}
