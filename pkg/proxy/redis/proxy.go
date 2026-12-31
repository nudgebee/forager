package redis

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"nudgebee/forager/pkg/proxy"
	"nudgebee/forager/pkg/proxy/netguard"
)

// readOnlyCommands lists the commands redis_command may run. A non-nil value
// lists the subcommands allowed, because the same command also has ones that
// change the server (CLIENT KILL, CLUSTER RESET, SLOWLOG RESET, MEMORY PURGE).
// CONFIG is left out on purpose: CONFIG GET returns the server's password.
var readOnlyCommands = map[string][]string{
	"get": nil, "mget": nil, "getrange": nil, "strlen": nil,
	"keys": nil, "scan": nil, "type": nil, "ttl": nil, "pttl": nil, "exists": nil,
	"hget": nil, "hmget": nil, "hgetall": nil, "hkeys": nil, "hvals": nil,
	"hlen": nil, "hexists": nil, "hstrlen": nil, "hscan": nil,
	"llen": nil, "lrange": nil, "lindex": nil,
	"scard": nil, "smembers": nil, "sismember": nil, "smismember": nil, "sscan": nil,
	"zcard": nil, "zcount": nil, "zrange": nil, "zrangebyscore": nil, "zrevrange": nil,
	"zrevrangebyscore": nil, "zscore": nil, "zmscore": nil, "zrank": nil, "zrevrank": nil, "zscan": nil,
	"xlen": nil, "xrange": nil, "xrevrange": nil, "xpending": nil,
	"ping": nil, "dbsize": nil, "info": nil, "time": nil, "lastsave": nil, "role": nil,

	"client": {"list", "info", "id", "getname"},
	"cluster": {"info", "nodes", "slots", "shards", "links", "myid", "keyslot",
		"countkeysinslot", "getkeysinslot"},
	"memory":  {"usage", "stats", "doctor", "malloc-stats"},
	"object":  {"encoding", "freq", "idletime", "refcount"},
	"slowlog": {"get", "len"},
	"xinfo":   {"stream", "groups", "consumers"},
}

func checkReadOnly(command string, args []any) error {
	name := strings.ToLower(command)
	subcommands, ok := readOnlyCommands[name]
	if !ok {
		return fmt.Errorf("command %q not allowed — only read-only commands are permitted", name)
	}
	if subcommands == nil {
		return nil
	}
	if len(args) > 0 {
		if sub, ok := args[0].(string); ok && slices.Contains(subcommands, strings.ToLower(sub)) {
			return nil
		}
	}
	return fmt.Errorf("command %q is only allowed with one of: %s", name, strings.Join(subcommands, ", "))
}

// Proxy implements the proxy.Proxy interface for Redis.
type Proxy struct {
	configMu sync.Mutex
	mu       sync.RWMutex
	client   *redis.Client
	config   Config
	logger   *slog.Logger
	closed   bool
}

// Config holds Redis connection parameters.
type Config struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	DB         int    `json:"db"`
	TLSEnabled bool   `json:"tls_enabled"`
}

// New creates a new Redis proxy.
func New(logger *slog.Logger) *Proxy {
	return &Proxy{logger: logger}
}

func (p *Proxy) Type() string { return "redis-proxy" }

func (p *Proxy) Configure(config map[string]any, creds map[string]string) error {
	return p.ConfigureContext(context.Background(), config, creds)
}

// ConfigureContext is Configure, giving up when ctx ends or after 10 seconds.
func (p *Proxy) ConfigureContext(ctx context.Context, config map[string]any, creds map[string]string) error {
	p.configMu.Lock()
	defer p.configMu.Unlock()

	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return fmt.Errorf("redis proxy is closed")
	}

	configJSON, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshaling redis config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return fmt.Errorf("parsing redis config: %w", err)
	}
	if cfg.Host == "" {
		return fmt.Errorf("redis host is required")
	}
	if cfg.Port == 0 {
		cfg.Port = 6379
	} else if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid redis port: %d", cfg.Port)
	}

	opts := buildRedisOptions(cfg, creds)
	client := redis.NewClient(opts)

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := ping(ctx, client); err != nil {
		_ = client.Close()
		return fmt.Errorf("redis ping failed: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		_ = client.Close()
		return fmt.Errorf("redis proxy is closed")
	}

	if p.client != nil {
		_ = p.client.Close()
	}
	p.client = client
	p.config = cfg

	p.logger.Info("redis connection established",
		"host", cfg.Host, "port", cfg.Port, "db", cfg.DB)
	return nil
}

// ping returns soon after ctx ends. go-redis ignores ctx while it waits for a
// reply; the attempt left behind ends when the caller closes the client.
func ping(ctx context.Context, client *redis.Client) error {
	done := make(chan error, 1)
	go func() { done <- client.Ping(ctx).Err() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// Most often the driver is about to return too, with an error that says more.
	select {
	case err := <-done:
		return err
	case <-time.After(500 * time.Millisecond):
		return ctx.Err()
	}
}

func (p *Proxy) HandleRequest(ctx context.Context, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	p.mu.RLock()
	client := p.client
	p.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("redis not configured")
	}

	switch req.Action {
	case "redis_info":
		return p.handleInfo(ctx, client, "")
	case "redis_info_section":
		section, _ := req.Params["section"].(string)
		return p.handleInfo(ctx, client, section)
	case "redis_slowlog":
		return p.handleSlowlog(ctx, client, req)
	case "redis_client_list":
		return p.handleClientList(ctx, client)
	case "redis_memory_stats":
		return p.handleMemoryStats(ctx, client)
	case "redis_command":
		return p.handleCommand(ctx, client, req)
	case "redis_cluster_info":
		return p.handleClusterInfo(ctx, client)
	case "redis_keyspace_stats":
		return p.handleInfo(ctx, client, "keyspace")
	default:
		return nil, fmt.Errorf("unknown redis action: %s", req.Action)
	}
}

func (p *Proxy) HealthCheck(ctx context.Context) error {
	p.mu.RLock()
	client := p.client
	p.mu.RUnlock()

	if client == nil {
		return fmt.Errorf("redis not configured")
	}
	return client.Ping(ctx).Err()
}

func (p *Proxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.closed = true
	if p.client != nil {
		err := p.client.Close()
		p.client = nil
		return err
	}
	return nil
}

// handleInfo returns parsed INFO output.
func (p *Proxy) handleInfo(ctx context.Context, client *redis.Client, section string) (*proxy.ActionResponse, error) {
	var result string
	var err error
	if section != "" {
		result, err = client.Info(ctx, section).Result()
	} else {
		result, err = client.Info(ctx).Result()
	}
	if err != nil {
		return nil, fmt.Errorf("redis INFO failed: %w", err)
	}

	parsed := parseRedisInfo(result)
	return jsonResponse(parsed)
}

// handleSlowlog returns recent slow log entries.
func (p *Proxy) handleSlowlog(ctx context.Context, client *redis.Client, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	count := int64(10)
	if v, ok := req.Params["count"].(float64); ok && v > 0 {
		count = int64(v)
	}

	entries, err := client.SlowLogGet(ctx, count).Result()
	if err != nil {
		return nil, fmt.Errorf("redis SLOWLOG GET failed: %w", err)
	}

	results := make([]map[string]any, len(entries))
	for i, e := range entries {
		results[i] = map[string]any{
			"id":          e.ID,
			"time":        e.Time,
			"duration_us": e.Duration.Microseconds(),
			"args":        e.Args,
			"client_addr": e.ClientAddr,
			"client_name": e.ClientName,
		}
	}
	return jsonResponse(map[string]any{"entries": results, "count": len(results)})
}

// handleClientList returns connected clients.
func (p *Proxy) handleClientList(ctx context.Context, client *redis.Client) (*proxy.ActionResponse, error) {
	result, err := client.ClientList(ctx).Result()
	if err != nil {
		return nil, fmt.Errorf("redis CLIENT LIST failed: %w", err)
	}
	return jsonResponse(map[string]any{"clients": result})
}

// handleMemoryStats returns MEMORY STATS output.
func (p *Proxy) handleMemoryStats(ctx context.Context, client *redis.Client) (*proxy.ActionResponse, error) {
	result, err := client.Do(ctx, "MEMORY", "STATS").Result()
	if err != nil {
		return nil, fmt.Errorf("redis MEMORY STATS failed: %w", err)
	}
	return jsonResponse(map[string]any{"memory_stats": jsonValue(result)})
}

// handleCommand executes a single read-only Redis command.
func (p *Proxy) handleCommand(ctx context.Context, client *redis.Client, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	command, _ := req.Params["command"].(string)
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, fmt.Errorf("missing command parameter")
	}

	argsRaw, _ := req.Params["args"].([]any)
	if err := checkReadOnly(command, argsRaw); err != nil {
		return nil, err
	}

	cmdArgs := append([]any{command}, argsRaw...)

	result, err := client.Do(ctx, cmdArgs...).Result()
	if err != nil {
		return nil, fmt.Errorf("redis command failed: %w", err)
	}
	return jsonResponse(map[string]any{"result": jsonValue(result)})
}

// handleClusterInfo returns CLUSTER INFO output.
func (p *Proxy) handleClusterInfo(ctx context.Context, client *redis.Client) (*proxy.ActionResponse, error) {
	result, err := client.ClusterInfo(ctx).Result()
	if err != nil {
		return nil, fmt.Errorf("redis CLUSTER INFO failed: %w", err)
	}
	parsed := parseRedisInfo(result)
	return jsonResponse(parsed)
}

// CollectMetadata returns version and connection info for the Redis server.
func (p *Proxy) CollectMetadata(ctx context.Context) (map[string]any, error) {
	p.mu.RLock()
	client := p.client
	cfg := p.config
	p.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("redis not configured")
	}

	meta := map[string]any{
		"host": cfg.Host,
		"port": cfg.Port,
	}

	info, err := client.Info(ctx, "server").Result()
	if err == nil {
		parsed := parseRedisInfo(info)
		if v, ok := parsed["server.redis_version"]; ok {
			meta["version"] = v
		}
		if v, ok := parsed["server.redis_mode"]; ok {
			meta["redis_mode"] = v
		}
		if v, ok := parsed["server.os"]; ok {
			meta["os"] = v
		}
	}

	return meta, nil
}

// parseRedisInfo parses Redis INFO format (key:value lines, # section headers).
func parseRedisInfo(info string) map[string]any {
	result := make(map[string]any)
	var currentSection string

	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			currentSection = strings.ToLower(strings.TrimPrefix(line, "# "))
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := parts[0]
		if currentSection != "" {
			key = currentSection + "." + key
		}
		result[key] = parts[1]
	}
	return result
}

// jsonValue makes a reply encodable. go-redis returns a RESP3 map (HGETALL,
// MEMORY STATS) as map[any]any and an infinite score as a float, and
// encoding/json refuses both.
func jsonValue(v any) any {
	switch t := v.(type) {
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			m[fmt.Sprint(k)] = jsonValue(e)
		}
		return m
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = jsonValue(e)
		}
		return out
	case float64:
		if math.IsInf(t, 0) || math.IsNaN(t) {
			return fmt.Sprint(t)
		}
	}
	return v
}

func jsonResponse(data any) (*proxy.ActionResponse, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("marshaling response: %w", err)
	}
	return &proxy.ActionResponse{
		StatusCode: 200,
		Data:       string(b),
	}, nil
}

func buildRedisOptions(cfg Config, creds map[string]string) *redis.Options {
	opts := &redis.Options{
		Addr: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		DB:   cfg.DB,
	}
	if password := creds["password"]; password != "" {
		opts.Password = password
	}
	if username := creds["username"]; username != "" {
		opts.Username = username
	}
	if cfg.TLSEnabled {
		opts.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		if net.ParseIP(cfg.Host) == nil {
			opts.TLSConfig.ServerName = cfg.Host
		}
	}
	opts.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second) // go-redis's own default
		defer cancel()
		conn, err := netguard.NewDialer().DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			conn = &cappedConn{TCPConn: tcp}
		}
		if opts.TLSConfig == nil {
			return conn, nil
		}
		// go-redis leaves TLS to a custom dialer, so without this the password
		// would be sent in the clear.
		tlsConfig := opts.TLSConfig.Clone()
		tlsConfig.ServerName = cfg.Host // an IP too: the certificate is checked against it
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return opts
}

// cappedConn fails a read once the reply to one command passes MaxResultBytes.
// go-redis holds a whole reply in memory before it returns any of it, so the
// limit has to be here. The pool drops the connection after the failed read.
type cappedConn struct {
	*net.TCPConn
	read int
}

// Write starts a new command, and with it a new reply.
func (c *cappedConn) Write(b []byte) (int, error) {
	c.read = 0
	return c.TCPConn.Write(b)
}

func (c *cappedConn) Read(b []byte) (int, error) {
	if c.read > proxy.MaxResultBytes {
		return 0, proxy.ErrResultTooLarge
	}
	n, err := c.TCPConn.Read(b)
	c.read += n
	return n, err
}
