package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// AuthError means the MCP server answered but refused the credentials.
type AuthError struct{ Status int }

func (e *AuthError) Error() string {
	return fmt.Sprintf("the MCP server rejected the credentials (HTTP %d)", e.Status)
}

// TestConnection proves that the URL is an MCP server that accepts the
// configured credentials, for the pre-save test: Configure alone sends nothing.
// It makes the first call a real request makes, the initialize handshake. A
// server that refuses initialize still serves requests without a session (see
// handleWithSession), so that one is asked for its tools instead.
//
// tested is false when nothing was sent: a stdio server is not started for it.
func (p *Proxy) TestConnection(ctx context.Context) (tested bool, err error) {
	if p.transport == "stdio" {
		return false, nil
	}
	resp, err := p.post(ctx, initializeBody(), "")
	if err != nil {
		return true, err
	}
	if resp.sessionID != "" {
		// In the background: a slow DELETE must not eat into the caller's deadline.
		go p.terminateSession(resp.sessionID)
	}
	first := checkMCPReply(resp)
	var refused *refusedError
	if !errors.As(first, &refused) {
		return true, first
	}
	resp, err = p.post(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), "")
	if err != nil {
		return true, err
	}
	if err := checkMCPReply(resp); errors.As(err, &refused) {
		return true, fmt.Errorf("initialize: %w; tools/list: %w", first, err)
	} else if err != nil {
		return true, err
	}
	return true, nil
}

// refusedError is an answer that does not serve the request, for a reason other
// than the credentials: a 4xx, a JSON-RPC error, or no JSON-RPC result.
type refusedError struct{ msg string }

func (e *refusedError) Error() string { return e.msg }

func authRefused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// checkMCPReply reports why resp is not a successful JSON-RPC reply. A web page
// answers 200 too, so the body has to be JSON-RPC with a result.
func checkMCPReply(resp httpResponse) error {
	switch {
	case authRefused(resp.StatusCode):
		return &AuthError{Status: resp.StatusCode}
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return &refusedError{fmt.Sprintf("MCP server returned HTTP %d", resp.StatusCode)}
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("MCP server returned HTTP %d", resp.StatusCode)
	}
	answered := false
	for _, msg := range rpcMessages(resp.Data) {
		if msg.Error != nil {
			return &refusedError{fmt.Sprintf("MCP server returned error %d: %s", msg.Error.Code, msg.Error.Message)}
		}
		answered = answered || len(msg.Result) > 0
	}
	if !answered {
		return &refusedError{"the reply is not a JSON-RPC result, so this URL is not an MCP server"}
	}
	return nil
}

type rpcMessage struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// rpcMessages reads the JSON-RPC messages in a reply. An SSE reply can carry a
// notification before the result, which parseSSE joins into one string, and can
// omit the space after "data:", which parseSSE leaves in place.
func rpcMessages(data string) []rpcMessage {
	var b strings.Builder
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "id:") ||
			strings.HasPrefix(line, "retry:") || strings.HasPrefix(line, ":") {
			continue
		}
		b.WriteString(strings.TrimPrefix(line, "data:"))
		b.WriteByte('\n')
	}
	var out []rpcMessage
	dec := json.NewDecoder(strings.NewReader(b.String()))
	for {
		var m rpcMessage
		if err := dec.Decode(&m); err != nil {
			return out
		}
		out = append(out, m)
	}
}
