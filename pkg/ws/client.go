package ws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"nudgebee/forager/pkg/version"
)

const (
	writeWait  = 10 * time.Second
	pongWait   = 40 * time.Second
	pingPeriod = 30 * time.Second

	// A reconnect waits a random time up to initialDelay, doubling after each
	// reconnect that does not hold a session, up to maxReconnectDelay. The
	// randomness keeps the agents of a relay that restarts from all redialing
	// it at once and then retrying in step.
	maxReconnectDelay = 10 * time.Second
	initialDelay      = 3 * time.Second

	// While the relay refuses the login, the wait doubles up to this instead:
	// a deleted or rotated key stays wrong until someone changes it, and until
	// then every retry is wasted. It never stops, because the key can also be
	// made valid again on the server, with no restart here.
	maxRefusedDelay = 5 * time.Minute

	defaultHealthPeriod = 10 * time.Minute
	initialHealthDelay  = 10 * time.Second
)

// errLoginRefused marks a dial the relay answered by refusing the credentials.
var errLoginRefused = errors.New("relay refused the login, check the access key and secret")

// HealthReportFunc returns per-datasource health to be sent to the relay.
type HealthReportFunc func(ctx context.Context) map[string]any

// DatasourceInventoryItem describes a locally configured datasource for auto-registration.
type DatasourceInventoryItem struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	ProxyType string `json:"proxy_type"`
	Name      string `json:"name"`
	// ReadOnly is the datasource's read_only line in the agent's own config
	// file, left out when it has none.
	ReadOnly *bool `json:"read_only,omitempty"`
}

// InventoryReportFunc returns the list of locally configured datasources.
type InventoryReportFunc func() []DatasourceInventoryItem

// MetadataReportFunc collects version and metadata from all datasources.
// Returns datasourceID → metadata map.
type MetadataReportFunc func(ctx context.Context) map[string]map[string]any

// AgentFacts is what the relay needs to know about this forager before
// trusting it with credentials: whether it rejects unsigned messages, and
// the key credentials must be sealed to. Sent in the greeting and repeated
// on every health report so the relay's copy does not go stale.
type AgentFacts struct {
	SigningEnforced bool
	EncPublicKey    string
	EncKeyID        string
	// SecretRefAllowlistSet reports whether forager.yaml restricts which
	// secret-manager refs http-proxy datasources may read. Nudgebee refuses a
	// new or re-pointed secret_ref on an HTTP datasource while it is false.
	SecretRefAllowlistSet bool
}

func (f AgentFacts) fields() map[string]any {
	out := map[string]any{"signing_enforced": f.SigningEnforced, "secret_ref_allowlist_set": f.SecretRefAllowlistSet}
	if f.EncPublicKey != "" {
		out["enc_public_key"] = f.EncPublicKey
		out["enc_key_id"] = f.EncKeyID
	}
	return out
}

// Client manages the WebSocket connection to the relay server.
type Client struct {
	relayURL     string
	accessKey    string
	accessSecret string
	handler      MessageHandler
	healthFn     HealthReportFunc
	healthPeriod time.Duration
	pingPeriod   time.Duration
	inventoryFn  InventoryReportFunc
	metadataFn   MetadataReportFunc
	facts        AgentFacts
	healthNow    chan struct{} // triggers an immediate health report
	metadataNow  chan struct{} // triggers a fresh metadata report

	conn   *websocket.Conn
	connMu sync.Mutex
	sendCh chan []byte

	logger *slog.Logger
	done   chan struct{}

	// connectedAt is when the current session was established; zero while
	// dialing. Written by connectAndServe and read by Run, on one goroutine.
	connectedAt time.Time
}

// MessageHandler processes incoming messages from the relay server.
type MessageHandler interface {
	HandleMessage(ctx context.Context, msg []byte) ([]byte, error)
}

// NewClient creates a new WebSocket client.
// healthCheckIntervalMin sets the health report interval in minutes. If <= 0, defaults to 10 minutes.
func NewClient(relayURL, accessKey, accessSecret string, handler MessageHandler, logger *slog.Logger, healthCheckIntervalMin int) *Client {
	period := defaultHealthPeriod
	if healthCheckIntervalMin > 0 {
		period = time.Duration(healthCheckIntervalMin) * time.Minute
	}
	return &Client{
		relayURL:     relayURL,
		accessKey:    accessKey,
		accessSecret: accessSecret,
		handler:      handler,
		healthPeriod: period,
		pingPeriod:   pingPeriod,
		sendCh:       make(chan []byte, 64),
		healthNow:    make(chan struct{}, 1),
		metadataNow:  make(chan struct{}, 1),
		logger:       logger,
		done:         make(chan struct{}),
	}
}

// SetHealthReporter sets the function called periodically to report datasource health.
func (c *Client) SetHealthReporter(fn HealthReportFunc) {
	c.healthFn = fn
}

// SetInventoryReporter sets the function called on connect to register local datasources.
func (c *Client) SetInventoryReporter(fn InventoryReportFunc) {
	c.inventoryFn = fn
}

// SetMetadataReporter sets the function called on connect to collect and send datasource metadata.
func (c *Client) SetMetadataReporter(fn MetadataReportFunc) {
	c.metadataFn = fn
}

// SetAgentFacts sets what the greeting and health reports say about this forager.
func (c *Client) SetAgentFacts(f AgentFacts) {
	c.facts = f
}

// Run connects and maintains the WebSocket connection with auto-reconnect.
// Blocks until context is cancelled.
func (c *Client) Run(ctx context.Context) error {
	var retry backoff

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		c.connectedAt = time.Time{}
		err := c.connectAndServe(ctx)
		if ctx.Err() != nil {
			return ctx.Err() // shutting down, not a lost session
		}
		if err != nil {
			c.logger.Warn("websocket session ended", "err", err)
		}
		held := !c.connectedAt.IsZero() && time.Since(c.connectedAt) >= maxReconnectDelay
		wait := retry.next(err, held, rand.Int64N)
		c.logger.Info("reconnecting to relay", "delay", wait.Round(time.Millisecond))

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// backoff counts failed connections to decide how long to wait before the next.
type backoff struct {
	attempt int // reconnects since the last session that held
	refused int // logins refused in a row
}

// next is how long to wait after a session that ended with err. held says
// whether it lasted a while, which starts the backoff over.
func (b *backoff) next(err error, held bool, randN func(n int64) int64) time.Duration {
	if errors.Is(err, errLoginRefused) {
		b.refused++
		return reconnectWait(initialDelay, maxRefusedDelay, b.refused-1, randN)
	}
	b.refused = 0
	if held {
		b.attempt = 0
	}
	b.attempt++
	return reconnectWait(initialDelay, maxReconnectDelay, b.attempt-1, randN)
}

// loginRefused reports whether an HTTP status answering the dial means the
// relay turned the credentials down. 429 is its answer once a client has used
// up its failed logins. A 5xx is the relay's own trouble and is retried soon.
func loginRefused(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	}
	return false
}

// reconnectWait is how long to wait before reconnect number attempt
// (0-based): a uniformly random duration up to base doubled attempt times,
// capped at limit ("full jitter"). randN returns a value in [0, n).
func reconnectWait(base, limit time.Duration, attempt int, randN func(n int64) int64) time.Duration {
	ceiling := min(base, limit)
	for i := 0; i < attempt && ceiling < limit; i++ {
		if ceiling > limit/2 { // doubling would pass limit, or overflow
			ceiling = limit
			break
		}
		ceiling *= 2
	}
	if ceiling <= 0 {
		return 0
	}
	if ceiling == math.MaxInt64 {
		return time.Duration(randN(math.MaxInt64))
	}
	return time.Duration(randN(int64(ceiling) + 1))
}

func (c *Client) connectAndServe(ctx context.Context) error {
	// Build auth header
	auth := base64.StdEncoding.EncodeToString([]byte(c.accessKey + ":" + c.accessSecret))
	header := http.Header{}
	header.Set("Authorization", "Basic "+auth)

	c.logger.Info("connecting to relay", "url", c.relayURL)

	conn, resp, err := websocket.DefaultDialer.DialContext(ctx, c.relayURL, header)
	if err != nil {
		if resp != nil {
			var body []byte
			if resp.Body != nil {
				body, _ = io.ReadAll(io.LimitReader(resp.Body, 1024))
				resp.Body.Close() // nolint:errcheck
			}
			if loginRefused(resp.StatusCode) {
				err = fmt.Errorf("%w: %w", errLoginRefused, err)
			}
			return fmt.Errorf("dial failed: %w (status=%d body=%q)", err, resp.StatusCode, body)
		}
		return fmt.Errorf("dial failed: %w", err)
	}

	c.connectedAt = time.Now()
	c.connMu.Lock()
	c.conn = conn
	c.connMu.Unlock()

	defer func() {
		_ = conn.Close()
		c.connMu.Lock()
		c.conn = nil
		c.connMu.Unlock()
	}()

	// Send greeting
	greeting := map[string]any{
		"action":           "auth",
		"agent_type":       "proxy",
		"version":          version.Version,
		"agent_version":    version.Version,
		"agent_commit":     version.Commit,
		"agent_build_time": version.BuildTime,
		"protocol_version": "1.0.0",
		"capabilities": map[string]bool{
			"http-proxy":      true,
			"db-proxy":        true,
			"mcp-proxy":       true,
			"ssh-proxy":       true,
			"mongo-proxy":     true,
			"redis-proxy":     true,
			"kafka-proxy":     true,
			"discovery-proxy": true,
			// Config sync extensions: credentials sealed to enc_public_key,
			// and an ack that lists every datasource's outcome.
			"credentials_enc":    true,
			"per_datasource_ack": true,
		},
	}
	for k, v := range c.facts.fields() {
		greeting[k] = v
	}
	greetingBytes, _ := json.Marshal(greeting)
	if err := conn.WriteMessage(websocket.TextMessage, greetingBytes); err != nil {
		return fmt.Errorf("greeting send failed: %w", err)
	}

	c.logger.Info("connected to relay, greeting sent")

	// Send datasource inventory for auto-registration
	c.sendInventory()

	// Setup ping/pong
	conn.SetReadDeadline(time.Now().Add(pongWait)) // nolint:errcheck
	conn.SetPongHandler(func(string) error {
		conn.SetReadDeadline(time.Now().Add(pongWait)) // nolint:errcheck
		return nil
	})

	// Start writer, pinger, reader
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// Close the connection when the context is cancelled so that
	// readLoop's blocking ReadMessage call returns immediately.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		// WriteControl, not WriteMessage: writeLoop may still be writing.
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(writeWait))
		_ = conn.Close()
	}()

	// Writer goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.writeLoop(ctx, conn)
	}()

	// Ping goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.pingLoop(ctx, conn)
	}()

	// Health reporting goroutine
	if c.healthFn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.healthReportLoop(ctx)
		}()
	}

	// Metadata goroutine: reports once per session, and again whenever a
	// config push changes the datasources (see TriggerMetadata).
	if c.metadataFn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.metadataLoop(ctx)
		}()
	}

	// Reader (blocking)
	err = c.readLoop(ctx, conn)

	cancel()
	wg.Wait()
	return err
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		conn.SetReadDeadline(time.Now().Add(pongWait)) // nolint:errcheck
		_, msg, err := conn.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				return nil
			}
			return fmt.Errorf("read error: %w", err)
		}

		// Process message in goroutine to not block reading
		go func(raw []byte) {
			resp, err := c.handler.HandleMessage(ctx, raw)
			if err != nil {
				c.logger.Error("handler error", "err", err)
				return
			}
			if resp != nil {
				c.Send(resp)
			}
		}(msg)
	}
}

func (c *Client) writeLoop(ctx context.Context, conn *websocket.Conn) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-c.sendCh:
			conn.SetWriteDeadline(time.Now().Add(writeWait)) // nolint:errcheck
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				c.logger.Error("write error", "err", err)
				return
			}
		}
	}
}

func (c *Client) pingLoop(ctx context.Context, conn *websocket.Conn) {
	ticker := time.NewTicker(c.pingPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// WriteControl is safe to call concurrently with writeLoop's
			// WriteMessage; a second WriteMessage caller panics in gorilla.
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				c.logger.Error("ping error", "err", err)
				return
			}
		}
	}
}

// TriggerHealthReport asks the health loop to report now instead of waiting
// for the next tick, e.g. after a datasource config push. Non-blocking;
// coalesces concurrent triggers.
func (c *Client) TriggerHealthReport() {
	select {
	case c.healthNow <- struct{}{}:
	default:
	}
}

func (c *Client) healthReportLoop(ctx context.Context) {
	// Wait a bit before first report to let datasources initialize
	select {
	case <-ctx.Done():
		return
	case <-time.After(initialHealthDelay):
	case <-c.healthNow:
		// A config sync arrived during the delay. Report now rather than wait it out.
	}

	ticker := time.NewTicker(c.healthPeriod)
	defer ticker.Stop()

	for {
		// Any trigger already pending is covered by the report about to be taken;
		// left in the channel it would fire a second full round of checks.
		select {
		case <-c.healthNow:
		default:
		}
		c.sendHealthReport(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-c.healthNow:
			// The report is about to go out; restart the period so the ticker does
			// not fire a second one right behind it.
			ticker.Reset(c.healthPeriod)
		}
	}
}

func (c *Client) sendInventory() {
	if c.inventoryFn == nil {
		return
	}

	items := c.inventoryFn()
	if len(items) == 0 {
		return
	}

	msg := map[string]any{
		"action":      "datasource_inventory",
		"datasources": items,
	}
	data, err := json.Marshal(msg)
	if err != nil {
		c.logger.Error("failed to marshal datasource inventory", "err", err)
		return
	}
	c.Send(data)
	c.logger.Info("sent datasource inventory for auto-registration", "datasource_count", len(items))
}

// TriggerMetadata asks for the datasource metadata to be reported again, e.g.
// after a config push created or changed a datasource. The server reads a
// discovery datasource's scope and pack versions from it, and sweeps on it;
// without a resend those stay as they were until the next reconnect.
// Non-blocking; coalesces concurrent triggers.
func (c *Client) TriggerMetadata() {
	select {
	case c.metadataNow <- struct{}{}:
	default:
	}
}

func (c *Client) metadataLoop(ctx context.Context) {
	for {
		// A trigger pending from before this report is covered by it.
		select {
		case <-c.metadataNow:
		default:
		}
		c.sendMetadata(ctx)

		select {
		case <-ctx.Done():
			return
		case <-c.metadataNow:
		}
	}
}

func (c *Client) sendMetadata(ctx context.Context) {
	if c.metadataFn == nil {
		return
	}

	metadata := c.metadataFn(ctx)
	if len(metadata) == 0 {
		return
	}

	msg := map[string]any{
		"action":   "datasource_metadata",
		"metadata": metadata,
	}
	data, err := json.Marshal(msg)
	if err != nil {
		c.logger.Error("failed to marshal datasource metadata", "err", err)
		return
	}
	c.Send(data)
	c.logger.Info("sent datasource metadata", "datasource_count", len(metadata))
}

func (c *Client) sendHealthReport(ctx context.Context) {
	report := c.healthFn(ctx)
	if len(report) == 0 {
		return
	}

	msg := map[string]any{
		"action":        "datasource_health_update",
		"datasources":   report,
		"agent_version": version.Version,
		"agent_commit":  version.Commit,
	}
	for k, v := range c.facts.fields() {
		msg[k] = v
	}
	data, err := json.Marshal(msg)
	if err != nil {
		c.logger.Error("failed to marshal health report", "err", err)
		return
	}
	c.Send(data)
	c.logger.Debug("sent datasource health report", "datasource_count", len(report))
}

// Send queues a message to be sent over the WebSocket.
func (c *Client) Send(msg []byte) {
	select {
	case c.sendCh <- msg:
	default:
		c.logger.Warn("send channel full, dropping message")
	}
}
