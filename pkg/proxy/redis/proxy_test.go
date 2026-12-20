package redis

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"

	"nudgebee/forager/pkg/proxy"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestProxy_Type(t *testing.T) {
	p := New(testLogger())
	if p.Type() != "redis-proxy" {
		t.Errorf("expected redis-proxy, got %s", p.Type())
	}
}

func TestProxy_NotConfigured(t *testing.T) {
	p := New(testLogger())
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "redis_info"})
	if err == nil || err.Error() != "redis not configured" {
		t.Errorf("expected 'redis not configured', got %v", err)
	}
}

func TestProxy_HealthCheck_NotConfigured(t *testing.T) {
	p := New(testLogger())
	err := p.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for health check on unconfigured proxy")
	}
}

func TestProxy_Close_NoClient(t *testing.T) {
	p := New(testLogger())
	if err := p.Close(); err != nil {
		t.Errorf("Close on nil client should not error: %v", err)
	}
}

func TestProxy_UnknownAction(t *testing.T) {
	// Can't test with nil client (returns not configured), but verify the path
	p := New(testLogger())
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "redis_unknown"})
	if err == nil || err.Error() != "redis not configured" {
		t.Errorf("expected not configured error, got %v", err)
	}
}

func TestProxy_Command_MissingParam(t *testing.T) {
	// Verify handleCommand validates command parameter
	p := New(testLogger())
	_, err := p.handleCommand(context.Background(), nil, &proxy.ActionRequest{
		Params: map[string]any{},
	})
	if err == nil || err.Error() != "missing command parameter" {
		t.Errorf("expected missing command error, got %v", err)
	}
}

func TestProxy_Command_NotAllowed(t *testing.T) {
	p := New(testLogger())
	_, err := p.handleCommand(context.Background(), nil, &proxy.ActionRequest{
		Params: map[string]any{"command": "DEL"},
	})
	if err == nil {
		t.Error("expected error for disallowed command")
	}
}

func TestParseRedisInfo(t *testing.T) {
	input := `# Server
redis_version:7.0.0
uptime_in_seconds:12345

# Clients
connected_clients:10
`
	result := parseRedisInfo(input)
	if result["server.redis_version"] != "7.0.0" {
		t.Errorf("expected 7.0.0, got %v", result["server.redis_version"])
	}
	if result["clients.connected_clients"] != "10" {
		t.Errorf("expected 10, got %v", result["clients.connected_clients"])
	}
	if result["server.uptime_in_seconds"] != "12345" {
		t.Errorf("expected 12345, got %v", result["server.uptime_in_seconds"])
	}
}

func TestCheckReadOnly(t *testing.T) {
	for _, line := range []string{
		"GET k", "get k", "HGET h f", "HMGET h f g", "HKEYS h", "SISMEMBER s m", "ZSCORE z m",
		"LINDEX l 0", "XRANGE s - +", "PING", "INFO", "DBSIZE", "CLIENT LIST", "client list",
		"CLUSTER NODES", "MEMORY USAGE k", "OBJECT ENCODING k", "SLOWLOG GET 10", "XINFO STREAM s",
	} {
		if err := checkLine(line); err != nil {
			t.Errorf("%s: expected it to be allowed, got %v", line, err)
		}
	}
	for _, line := range []string{
		"SET k v", "DEL k", "HSET h f v", "FLUSHALL", "CONFIG GET requirepass", "EVAL x 0",
		"CLIENT", "CLIENT KILL TYPE normal", "CLIENT PAUSE 1000", "CLIENT REPLY OFF",
		"CLUSTER RESET", "CLUSTER FAILOVER", "SLOWLOG RESET", "MEMORY PURGE",
	} {
		if err := checkLine(line); err == nil {
			t.Errorf("%s: expected it to be refused", line)
		}
	}
	if err := checkReadOnly("CLIENT", []any{float64(1)}); err == nil {
		t.Error("expected a subcommand that is not text to be refused")
	}
}

func checkLine(line string) error {
	words := strings.Fields(line)
	args := make([]any, 0, len(words))
	for _, w := range words[1:] {
		args = append(args, w)
	}
	return checkReadOnly(words[0], args)
}

// A map reply is what HGETALL returns over RESP3, the protocol go-redis picks
// on Redis 6 and later.
func TestProxy_Command_MapReply(t *testing.T) {
	p := New(testLogger())
	client := redis.NewClient(&redis.Options{Addr: serveReply(t, "%2\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n,inf\r\n")})
	defer func() { _ = client.Close() }()

	resp, err := p.handleCommand(context.Background(), client, &proxy.ActionRequest{
		Params: map[string]any{"command": "HGETALL", "args": []any{"h"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"result":{"a":"1","b":"+Inf"}}`; resp.Data != want {
		t.Errorf("got %v, want %s", resp.Data, want)
	}
}

// serveReply runs a server that answers HGETALL with reply and refuses the
// commands the client sends while connecting, which go-redis tolerates.
func serveReply(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					var n int
					if _, err := fmt.Fscanf(r, "*%d\r\n", &n); err != nil {
						return
					}
					var name string
					for i := range n {
						if _, err := r.ReadString('\n'); err != nil { // $<length>
							return
						}
						word, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if i == 0 {
							name = strings.ToLower(strings.TrimSpace(word))
						}
					}
					out := "-ERR unknown command\r\n"
					if name == "hgetall" {
						out = reply
					}
					if _, err := conn.Write([]byte(out)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestBuildRedisOptions_TLS(t *testing.T) {
	cfg := Config{
		Host:       "redis.internal.net",
		Port:       6380,
		DB:         2,
		TLSEnabled: true,
	}
	creds := map[string]string{
		"username": "admin",
		"password": "secret-password",
	}

	opts := buildRedisOptions(cfg, creds)
	if opts.Addr != "redis.internal.net:6380" {
		t.Errorf("expected Addr redis.internal.net:6380, got %s", opts.Addr)
	}
	if opts.DB != 2 {
		t.Errorf("expected DB 2, got %d", opts.DB)
	}
	if opts.Username != "admin" {
		t.Errorf("expected Username admin, got %s", opts.Username)
	}
	if opts.Password != "secret-password" {
		t.Errorf("expected Password secret-password, got %s", opts.Password)
	}
	if opts.TLSConfig == nil {
		t.Fatal("expected TLSConfig to be non-nil when TLSEnabled is true")
	}
	if opts.TLSConfig.ServerName != "redis.internal.net" {
		t.Errorf("expected ServerName redis.internal.net, got %s", opts.TLSConfig.ServerName)
	}
	if opts.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("expected MinVersion TLS 1.2 (%x), got %x", tls.VersionTLS12, opts.TLSConfig.MinVersion)
	}
}

func TestBuildRedisOptions_Plaintext(t *testing.T) {
	cfg := Config{
		Host:       "127.0.0.1",
		Port:       6379,
		DB:         0,
		TLSEnabled: false,
	}
	creds := map[string]string{}

	opts := buildRedisOptions(cfg, creds)
	if opts.Addr != "127.0.0.1:6379" {
		t.Errorf("expected Addr 127.0.0.1:6379, got %s", opts.Addr)
	}
	if opts.TLSConfig != nil {
		t.Errorf("expected TLSConfig to be nil when TLSEnabled is false, got %+v", opts.TLSConfig)
	}
}

func TestBuildRedisOptions_TLS_IP(t *testing.T) {
	cfg := Config{
		Host:       "10.0.0.1",
		Port:       6379,
		DB:         0,
		TLSEnabled: true,
	}
	creds := map[string]string{}

	opts := buildRedisOptions(cfg, creds)
	if opts.TLSConfig == nil {
		t.Fatal("expected TLSConfig to be non-nil")
	}
	if opts.TLSConfig.ServerName != "" {
		t.Errorf("expected empty ServerName for IP host, got %s", opts.TLSConfig.ServerName)
	}
	if opts.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("expected MinVersion TLS 1.2 (%x), got %x", tls.VersionTLS12, opts.TLSConfig.MinVersion)
	}
}

func TestBuildRedisOptions_TLS_IPv6(t *testing.T) {
	cfg := Config{
		Host:       "2001:db8::1",
		Port:       6379,
		DB:         0,
		TLSEnabled: true,
	}
	creds := map[string]string{}

	opts := buildRedisOptions(cfg, creds)
	if opts.Addr != "[2001:db8::1]:6379" {
		t.Errorf("expected Addr [2001:db8::1]:6379, got %s", opts.Addr)
	}
	if opts.TLSConfig == nil {
		t.Fatal("expected TLSConfig to be non-nil")
	}
	if opts.TLSConfig.ServerName != "" {
		t.Errorf("expected empty ServerName for IPv6 address, got %s", opts.TLSConfig.ServerName)
	}
	if opts.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("expected MinVersion TLS 1.2 (%x), got %x", tls.VersionTLS12, opts.TLSConfig.MinVersion)
	}
}

func TestProxy_Configure_Validation(t *testing.T) {
	p := New(testLogger())

	// Missing host
	err := p.Configure(map[string]any{"port": 6379}, nil)
	if err == nil || err.Error() != "redis host is required" {
		t.Errorf("expected 'redis host is required', got %v", err)
	}

	// Invalid port negative
	err = p.Configure(map[string]any{"host": "127.0.0.1", "port": -1}, nil)
	if err == nil || err.Error() != "invalid redis port: -1" {
		t.Errorf("expected 'invalid redis port: -1', got %v", err)
	}

	// Invalid port too high
	err = p.Configure(map[string]any{"host": "127.0.0.1", "port": 70000}, nil)
	if err == nil || err.Error() != "invalid redis port: 70000" {
		t.Errorf("expected 'invalid redis port: 70000', got %v", err)
	}
}

func TestProxy_Close_Lifecycle(t *testing.T) {
	p := New(testLogger())
	if err := p.Close(); err != nil {
		t.Fatalf("expected nil error on close, got %v", err)
	}

	// Configure on a closed proxy should return closed error
	err := p.Configure(map[string]any{"host": "127.0.0.1", "port": 6379}, nil)
	if err == nil || err.Error() != "redis proxy is closed" {
		t.Errorf("expected 'redis proxy is closed', got %v", err)
	}
}

func TestProxy_Configure_JSONErrors(t *testing.T) {
	p := New(testLogger())

	// Unmarshalable value like channel
	err := p.Configure(map[string]any{"host": make(chan int)}, nil)
	if err == nil || !strings.Contains(err.Error(), "marshaling redis config") {
		t.Errorf("expected marshaling redis config error, got %v", err)
	}

	// Invalid type for port
	err = p.Configure(map[string]any{"port": "invalid-port-string"}, nil)
	if err == nil || !strings.Contains(err.Error(), "parsing redis config") {
		t.Errorf("expected parsing redis config error, got %v", err)
	}
}

func TestJSONResponse_Error(t *testing.T) {
	_, err := jsonResponse(make(chan int))
	if err == nil || !strings.Contains(err.Error(), "marshaling response") {
		t.Errorf("expected marshaling response error, got %v", err)
	}
}
