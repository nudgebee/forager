package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// ActionRequest is an incoming request from the relay server.
// All requests use a unified format with datasource_id for routing.
type ActionRequest struct {
	RequestID    string         `json:"request_id"`
	DatasourceID string         `json:"datasource_id"`
	Action       string         `json:"action"`
	Params       map[string]any `json:"params,omitempty"`

	// HTTP fields (populated when action is "http_request")
	Method string              `json:"method,omitempty"`
	URL    string              `json:"url,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	Body   string              `json:"body,omitempty"`
}

// Machine-readable error codes carried in ActionResponse.ErrorCode so the
// server can tell "this forager cannot serve the request" (worth retrying on
// another forager) apart from an upstream's own HTTP error.
const (
	ErrCodeDatasourceNotFound  = "datasource_not_found"
	ErrCodeUpstreamUnreachable = "upstream_unreachable"
	ErrCodeAmbiguousDatasource = "ambiguous_datasource"
	ErrCodeRequestRefused      = "request_refused"
	ErrCodeResponseTooLarge    = "response_too_large"
)

// ErrUpstreamUnreachable marks failures to reach the target datasource at the
// network level (DNS, dial, TLS handshake, timeout) as opposed to the target
// answering with an error. Proxies wrap it with %w.
var ErrUpstreamUnreachable = errors.New("upstream unreachable")

// ErrRequestRefused marks a request a proxy refused by its own rule before
// sending anything upstream, such as a write to a read-only datasource.
// Retrying it on another forager gives the same answer.
var ErrRequestRefused = errors.New("request refused")

// ErrResponseTooLarge marks an upstream reply larger than the datasource's
// max_response_bytes. The caller can narrow the request and try again.
var ErrResponseTooLarge = errors.New("response exceeds max_response_bytes")

// MaxResultBytes is the most a database or Redis datasource returns for one
// request. The relay by default discards a larger message.
const MaxResultBytes = 32 << 20

// ErrResultTooLarge marks a database or Redis result over MaxResultBytes.
var ErrResultTooLarge = errors.New("the result is larger than 32 MiB; ask for less data at a time")

// ActionResponse is the response sent back to the relay server.
type ActionResponse struct {
	StatusCode int    `json:"status_code"`
	RequestID  string `json:"request_id"`
	Action     string `json:"action,omitempty"`

	// ErrorCode is a stable machine-readable reason set on error responses
	// (see ErrCode* constants). Empty for successes and uncategorised errors.
	ErrorCode string `json:"error_code,omitempty"`

	// Data carries the payload as an opaque string. It is a string because
	// some actions return things that are not JSON at all — an HTTP response
	// body, raw MCP bytes — and because every existing consumer decodes it
	// as one. Actions that return JSON therefore double-encode it here, and
	// callers parse twice.
	Data string `json:"data,omitempty"`

	// Result carries a structured payload as JSON, parsed once by the
	// caller. New actions should set this instead of Data.
	//
	// Both fields exist because changing Data's type would alter the wire
	// shape for every action and break consumers in lockstep, for the sake
	// of one Unmarshal. Setting both would instead double the payload —
	// a package inventory is megabytes — so an action populates exactly one.
	Result json.RawMessage `json:"result,omitempty"`
}

// Proxy is the interface that all proxy modules must implement.
type Proxy interface {
	// Type returns the proxy module type (e.g. "http-proxy", "db-proxy", "mcp-proxy").
	Type() string

	// Configure applies datasource configuration and credentials.
	Configure(config map[string]any, creds map[string]string) error

	// HandleRequest executes an action and returns a response.
	HandleRequest(ctx context.Context, req *ActionRequest) (*ActionResponse, error)

	// HealthCheck tests connectivity to the target datasource.
	HealthCheck(ctx context.Context) error

	// Close drains connections and releases resources.
	Close() error
}

// ContextConfigurer is a Proxy whose Configure can be cancelled. It returns soon
// after ctx ends, even if the datasource never answers.
type ContextConfigurer interface {
	ConfigureContext(ctx context.Context, config map[string]any, creds map[string]string) error
}

// Registry manages datasource proxies by their ID.
type Registry struct {
	mu      sync.RWMutex
	proxies map[string]Proxy // datasource ID → Proxy
	configs map[string]DatasourceEntry
	// lastSuccess is the RFC3339 time of each datasource's last passing health check.
	lastSuccess map[string]string

	reqErrMu  sync.Mutex
	reqErrors map[string]requestError // datasource ID → last unrecovered request failure
}

type requestError struct {
	msg string
	at  time.Time
}

// requestErrorTTL bounds how long a request failure is reported without a
// later successful request to the same datasource.
const requestErrorTTL = 15 * time.Minute

// RecordRequestResult notes the outcome of a proxied request. A failure that
// looks like an integration problem (see IsIntegrationError) is reported on
// the next health report (deduplicated per datasource, latest wins); a
// success clears it. Failures caused by the caller — bad input, policy
// rejections, a cancelled or timed-out request context — are ignored.
//
// Lock order is mu → reqErrMu everywhere.
func (r *Registry) RecordRequestResult(ctx context.Context, datasourceID string, err error) {
	var msg string
	if err != nil {
		if ctx.Err() != nil || !IsIntegrationError(err) {
			return
		}
		msg = RedactError(err.Error()) // outside the locks: several regexes
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	// Ignore results for datasources that were removed while the request was
	// in flight, so they cannot resurrect an entry nothing will clean up.
	if _, ok := r.proxies[datasourceID]; !ok {
		return
	}

	r.reqErrMu.Lock()
	defer r.reqErrMu.Unlock()
	if err == nil {
		delete(r.reqErrors, datasourceID)
		return
	}
	if r.reqErrors == nil {
		r.reqErrors = make(map[string]requestError)
	}
	r.reqErrors[datasourceID] = requestError{msg: msg, at: time.Now()}
}

// clearRequestError drops any recorded request failure for a datasource.
// Callers hold r.mu.
func (r *Registry) clearRequestError(datasourceID string) {
	r.reqErrMu.Lock()
	delete(r.reqErrors, datasourceID)
	r.reqErrMu.Unlock()
}

func (r *Registry) recentRequestError(datasourceID string) (string, bool) {
	r.reqErrMu.Lock()
	defer r.reqErrMu.Unlock()
	e, ok := r.reqErrors[datasourceID]
	if !ok {
		return "", false
	}
	if time.Since(e.at) > requestErrorTTL {
		delete(r.reqErrors, datasourceID)
		return "", false
	}
	return e.msg, true
}

// DatasourceEntry stores the proxy and its metadata.
type DatasourceEntry struct {
	ID               string
	Type             string // postgresql, mysql, http, mcp
	ProxyType        string // db-proxy, http-proxy, mcp-proxy
	Name             string
	CredentialSource string
	CredentialRef    string
	ReadOnly         *bool // read_only in the agent's own config file; nil without one
}

// NewRegistry creates a new empty proxy registry.
func NewRegistry() *Registry {
	return &Registry{
		proxies: make(map[string]Proxy),
		configs: make(map[string]DatasourceEntry),

		lastSuccess: make(map[string]string),
	}
}

// Get returns the proxy for a given datasource ID.
func (r *Registry) Get(datasourceID string) (Proxy, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.proxies[datasourceID]
	return p, ok
}

// Register adds or replaces a proxy for a datasource.
func (r *Registry) Register(id string, entry DatasourceEntry, p Proxy) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Close existing proxy if replacing
	if old, exists := r.proxies[id]; exists {
		old.Close() // nolint:errcheck
	}

	r.proxies[id] = p
	r.configs[id] = entry
	// A replaced datasource may point at a different target; its old last_success
	// says nothing about the new one.
	delete(r.lastSuccess, id)
	// A replaced proxy is a new configuration; the old failure no longer applies.
	r.clearRequestError(id)
}

// Remove removes and closes a proxy by datasource ID. The entry is removed
// even when Close fails, so a removed datasource never keeps serving.
func (r *Registry) Remove(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if p, exists := r.proxies[id]; exists {
		delete(r.proxies, id)
		delete(r.configs, id)
		delete(r.lastSuccess, id)
		r.clearRequestError(id)
		if err := p.Close(); err != nil {
			return fmt.Errorf("closing proxy %s: %w", id, err)
		}
	}
	return nil
}

// All returns all registered datasource IDs.
func (r *Registry) All() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := make([]string, 0, len(r.proxies))
	for id := range r.proxies {
		ids = append(ids, id)
	}
	return ids
}

// DatasourceHealth represents the health status of a single datasource.
type DatasourceHealth struct {
	Type      string `json:"type"`
	ProxyType string `json:"proxy_type"`
	Name      string `json:"name"`
	Status    string `json:"status"` // "healthy", "error", "unknown"
	Error     string `json:"error,omitempty"`
	// ErrorClass is set only while Status is "error"; it clears on the next
	// successful check, so the report always reflects current state.
	ErrorClass string `json:"error_class,omitempty"`
	LastCheck  string `json:"last_check"` // RFC3339

	// Reachable is true when the datasource's health check succeeded from this
	// forager. With several foragers per account the server uses it to pick one
	// that can actually see the datasource.
	Reachable   bool   `json:"reachable"`
	LatencyMs   int64  `json:"latency_ms"`
	LastSuccess string `json:"last_success,omitempty"` // RFC3339
}

const (
	// defaultHealthCheckConcurrency bounds the number of simultaneous datasource
	// health checks to prevent resource and file descriptor exhaustion.
	defaultHealthCheckConcurrency = 16
)

// HealthReport runs health checks on all registered datasources concurrently and returns a map
// of datasource ID → health status. Used for periodic reporting to the cloud.
func (r *Registry) HealthReport(ctx context.Context) map[string]DatasourceHealth {
	r.mu.RLock()
	type target struct {
		id    string
		proxy Proxy
		cfg   DatasourceEntry
	}
	targets := make([]target, 0, len(r.proxies))
	for id, p := range r.proxies {
		if cfg, ok := r.configs[id]; ok {
			targets = append(targets, target{id: id, proxy: p, cfg: cfg})
		}
	}
	r.mu.RUnlock()

	if len(targets) == 0 {
		return make(map[string]DatasourceHealth)
	}

	if err := ctx.Err(); err != nil {
		report := make(map[string]DatasourceHealth, len(targets))
		now := time.Now().UTC().Format(time.RFC3339)
		for _, t := range targets {
			report[t.id] = DatasourceHealth{
				Type:       t.cfg.Type,
				ProxyType:  t.cfg.ProxyType,
				Name:       t.cfg.Name,
				Status:     "error",
				Error:      RedactError(err.Error()),
				ErrorClass: ErrorClass(t.cfg.ProxyType),
				LastCheck:  now,
			}
		}
		return report
	}

	results := make([]DatasourceHealth, len(targets))
	// superseded marks a datasource that was replaced or removed while its check ran.
	// The check then hit a closed proxy, so its result says nothing about the target.
	superseded := make([]bool, len(targets))
	now := time.Now().UTC().Format(time.RFC3339)
	var wg sync.WaitGroup

	limit := defaultHealthCheckConcurrency
	if len(targets) < limit {
		limit = len(targets)
	}

	targetsChan := make(chan int, len(targets))
	for i := range targets {
		targetsChan <- i
	}
	close(targetsChan)

	// Run health checks concurrently using a worker pool to prevent a single
	// slow or timing-out datasource from blocking other datasources while preventing
	// unbounded goroutine and network resource exhaustion.
	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range targetsChan {
				t := targets[idx]
				health := DatasourceHealth{
					Type:      t.cfg.Type,
					ProxyType: t.cfg.ProxyType,
					Name:      t.cfg.Name,
					LastCheck: now,
				}

				if err := ctx.Err(); err != nil {
					health.Status = "error"
					health.Error = RedactError(err.Error())
					health.ErrorClass = ErrorClass(t.cfg.ProxyType)
					results[idx] = health
					continue
				}

				start := time.Now()
				err := func() (err error) {
					defer func() {
						if rec := recover(); rec != nil {
							err = fmt.Errorf("panic: %v", rec)
						}
					}()
					checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					return t.proxy.HealthCheck(checkCtx)
				}()

				health.LatencyMs = time.Since(start).Milliseconds()

				r.mu.Lock()
				if r.proxies[t.id] != t.proxy {
					r.mu.Unlock()
					superseded[idx] = true
					continue
				}
				if err == nil {
					// The target answered, whatever recent requests did.
					health.Reachable = true
					health.LastSuccess = now
					r.lastSuccess[t.id] = now
				} else {
					health.LastSuccess = r.lastSuccess[t.id]
				}
				if err != nil {
					health.Status = "error"
					health.Error = RedactError(err.Error())
					health.ErrorClass = ErrorClass(t.cfg.ProxyType)
				} else if msg, ok := r.recentRequestError(t.id); ok {
					health.Status = "error"
					health.Error = msg
					health.ErrorClass = ErrorClass(t.cfg.ProxyType)
				} else {
					health.Status = "healthy"
				}
				r.mu.Unlock()

				results[idx] = health
			}
		}()
	}

	wg.Wait()

	report := make(map[string]DatasourceHealth, len(targets))
	for i, t := range targets {
		if superseded[i] {
			// Left out rather than reported unreachable: the next report covers the
			// new proxy, and reachability drives routing.
			continue
		}
		report[t.id] = results[i]
	}
	return report
}

// List returns a copy of all registered datasource entries.
func (r *Registry) List() map[string]DatasourceEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make(map[string]DatasourceEntry, len(r.configs))
	for id, entry := range r.configs {
		result[id] = entry
	}
	return result
}

// MetadataCollector is an optional interface proxies can implement
// to report version and metadata about the underlying datasource.
type MetadataCollector interface {
	CollectMetadata(ctx context.Context) (map[string]any, error)
}

// CollectAllMetadata runs CollectMetadata on all proxies that implement MetadataCollector,
// in parallel with a per-datasource timeout. Returns datasourceID → metadata map.
func (r *Registry) CollectAllMetadata(ctx context.Context, timeout time.Duration) map[string]map[string]any {
	r.mu.RLock()
	type entry struct {
		id        string
		collector MetadataCollector
	}
	var collectors []entry
	for id, p := range r.proxies {
		if mc, ok := p.(MetadataCollector); ok {
			collectors = append(collectors, entry{id, mc})
		}
	}
	r.mu.RUnlock()

	if len(collectors) == 0 {
		return nil
	}

	result := make(map[string]map[string]any, len(collectors))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, e := range collectors {
		wg.Add(1)
		go func(dsID string, mc MetadataCollector) {
			defer wg.Done()
			collectCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			meta, err := mc.CollectMetadata(collectCtx)
			if err != nil {
				slog.Warn("metadata collection failed", "datasource", dsID, "err", err)
				return
			}
			mu.Lock()
			result[dsID] = meta
			mu.Unlock()
		}(e.id, e.collector)
	}

	wg.Wait()
	return result
}

// CloseAll closes all registered proxies.
func (r *Registry) CloseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for id, p := range r.proxies {
		p.Close() // nolint:errcheck
		delete(r.proxies, id)
		delete(r.configs, id)
		r.clearRequestError(id)
	}
}
