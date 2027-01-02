# Proxy Modules

Every proxy implements the `Proxy` interface:

```go
type Proxy interface {
    Type() string
    Configure(config map[string]any, creds map[string]string) error
    HandleRequest(ctx context.Context, req *ActionRequest) (*ActionResponse, error)
    HealthCheck(ctx context.Context) error
    Close() error
}
```

Optional `MetadataCollector` interface for reporting version/connection info:

```go
type MetadataCollector interface {
    CollectMetadata(ctx context.Context) (map[string]any, error)
}
```

## DB Proxy (`db-proxy`)

Supports PostgreSQL, MySQL, MSSQL, ClickHouse, Oracle. Opens a connection pool, executes SQL queries, returns results as JSON.

A result over 32 MiB fails with `error_code` `response_too_large`. The size is that of the JSON sent back, in which a binary value can take up to six times its own size. The Redis proxy has the same limit for each reply, and PostgreSQL for each row. A ClickHouse query also fails when the server sends more than 64 MiB for it, even if `max_rows` would keep less, because it sends rows in blocks of up to 65,000: add a `LIMIT` or select fewer columns. MySQL and SQL Server have the same 64 MiB limit. A change whose result is over a limit, such as an `INSERT … RETURNING`, is stopped and reported as failed, and the error says that some or all of its changes may have been saved.

**Config:** `host`, `port`, `database`, `db_type`
**Creds:** `username`, `password`

`read_only: true` runs a PostgreSQL or MySQL query in a read-only transaction. On MySQL and MariaDB the query must also start with `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN`, `TABLE` or `VALUES`. A ClickHouse query must start with `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN` or `EXISTS`, and runs with the `readonly = 1` setting, unless the login is read-only already. A request can ask for it, and in local YAML it holds for every query of that datasource; see [`read_only`](configuration.md#read_only).

## HTTP Proxy (`http-proxy`)

Generic reverse proxy for any HTTP API. Forwards method, URL, headers, body. Base64-encodes response body.

**Config:** `base_url`, `auth_type`, `tls_skip_verify`, `follow_redirects` (same-origin only), `max_response_bytes` (default 256 MiB; larger upstream responses fail instead of exhausting memory)
**Auth types:** `basic`, `bearer`, `custom_header`
**Creds:**
- basic: `username`, `password`
- bearer: `bearer_token`
- custom_header: `custom_header_name`, `custom_header_value`
- TLS (optional, PEM): `ca_cert` to trust a private CA, `client_cert` + `client_key` for mTLS. Each also accepts a `*_file` path (e.g. `ca_cert_file`) in local YAML so Kubernetes can mount a Secret.

In local YAML, `tls_skip_verify`, `follow_redirects` and `max_response_bytes` are datasource fields next to `url`.

### Prometheus datasources

`type: prometheus` uses this proxy. Its health check requires a 2xx from `/-/ready`, falling back to `/api/v1/status/buildinfo` for Prometheus-compatible stores (Mimir, VictoriaMetrics, Thanos). A 404 or 401 from a wrong host or reverse proxy is reported as an error. Other `http` datasources keep the looser check (any status below 500).

### Argo CD and RabbitMQ datasources (read-only)

`type: argocd` (the Argo CD API server) and `type: rabbitmq` (the RabbitMQ management API, usually port 15672) use this proxy and are **read-only**. The credential stays on this machine and may be an admin token Nudgebee cannot narrow, so forager enforces the rule itself, whoever sends the request:

- Only `GET` and `HEAD` are sent. Any other method is refused before anything reaches the upstream. There is no setting to allow writes.
- For `argocd`, forager also refuses:
  - a path with a `stream` segment, because stream endpoints never end;
  - a `refresh` query parameter, because an application GET with `refresh` starts a reconcile;
  - a `follow` query parameter, because log endpoints with `follow=true` never end.

  Path and query are checked after decoding, so `%72efresh` is refused like `refresh`. A query string that doesn't parse is refused.
- `follow_redirects` re-applies these checks to every redirect target.
- A pushed `probe` is held to the same rule. A probe that would be refused, such as a `POST` or a stream path, fails the configure.
- The `vm_service_map` action is refused.
- `max_response_bytes` defaults to 8 MiB and can only be set lower. Base64-encoded, 8 MiB stays under what the relay carries. Narrow large reads with Argo CD's `fields=` parameter, or RabbitMQ's `columns=` and paging.

A refused request fails with `error_code: request_refused`. A reply over the limit fails with `error_code: response_too_large`. Neither is worth retrying on another forager.

Health checks need the credential to work:
- **RabbitMQ:** `GET /api/whoami` must answer 2xx.
- **Argo CD:** `GET /api/v1/session/userinfo` must answer 2xx with `"loggedIn": true`. That endpoint needs no RBAC permission, so a read-only token passes. It answers 200 with `"loggedIn": false` for a token it doesn't accept, which reads unhealthy.

The rule is tied to the datasource type, not to the credential. If the same Argo CD token is also reachable another way, for example a secret-manager entry under an allowlisted `secret_ref` prefix used by a plain `http` integration, that path has no method rule. Keep such tokens out of the allowlist.

### Customer-run metrics store

For VM metrics the customer runs the store and the agents write to it directly. The forager only carries queries:

```
node-agent (on each VM) --remote-write--> customer Prometheus <--queries-- forager <--relay-- server
```

Requirements for the store:
- Remote-write receiving enabled (Prometheus `--web.enable-remote-write-receiver`, or the equivalent in Mimir/VictoriaMetrics).
- Write authentication (basic or bearer) so only the VMs' agents can push.
- TLS on both the write and query endpoints. Use `ca_cert` / mTLS above when the certificate comes from a private CA.
- The forager host must be able to reach the query endpoint. The VMs only need to reach the write endpoint.

With more than one forager in an account the relay queue is shared, so a request can land on a forager that cannot see the store. Foragers expose what the server needs to avoid that:
- `datasource_health_update` carries `reachable`, `latency_ms` and `last_success` per datasource. Route to a forager where the datasource is reachable.
- Error responses carry `error_code`: `datasource_not_found` (this forager has no such datasource) and `upstream_unreachable` (the request never reached the store: DNS, dial or TLS handshake failure) are safe to retry on another forager. An upstream HTTP error (including 4xx/5xx from the store) is passed through unchanged and should not be retried elsewhere. A timeout or connection reset after the request was sent has no `error_code`, since the store may already be running it.
- A health update is sent immediately after each `datasource_config_sync`, so a newly connected store reports without waiting for the next interval.
- A request without `datasource_id` is only accepted when exactly one `http-proxy` datasource exists; otherwise it fails with `ambiguous_datasource` (HTTP 400). Always send `datasource_id`.

### `vm_service_map`

An action of the `http-proxy` on a Prometheus datasource that holds node-agent series. It answers "which service calls which" for a VM fleet from the store, so the server never has to pull the raw series over the relay. A call fails on an HTTP 5xx status (plus a non-OK gRPC status, since gRPC rides over the same HTTP counters), or `failed` for other protocols.

**Params:** `start`, `end` (RFC3339; default the 15 minutes ending now; at most 24h).

The queries are a fixed set — nothing from the request reaches PromQL, so the action cannot be used to read anything else from the store:

| Source series | Used for |
|---|---|
| `node_cloud_info`, `node_info`, `node_net_interface_ip` | the hosts that reported in the window: instance id, hostname, addresses |
| `container_info`, `container_application_type`, `container_net_tcp_listen_info` | the active services on each host — systemd units and containers — with image, application types and listen addresses |
| `container_<protocol>_{requests,queries}_total` and `..._duration_seconds_total` | requests, errors and average latency per call, for http, postgres, mysql, redis, memcached, mongo, kafka, cassandra, clickhouse, zookeeper, foundationdb, dubbo |
| `container_net_tcp_{successful,failed}_connects_total`, `..._connection_time_seconds_total` | calls on destinations with no application protocol seen (reported as `tcp`) |
| `container_net_tcp_bytes_{sent,received}_total` | bytes per call |

A service is a container id the node-agent reports: `/system.slice/<unit>.service` (systemd), `/docker/<name>` (docker), or an orchestrator path whose last element is the workload. Login sessions, slices and scopes are not services.

Each edge goes from a service to a destination. The forager resolves a destination address that belongs to a reporting host: `destination_host` is that host, and `destination_service` is the service listening on that port there (an exact address match wins over a wildcard listener; a port several services share is left unresolved). A same-host call is reported by the agent as the name `localhost` with no address, so it is never resolved to a specific local service — it still appears as an edge to `localhost` so the call stays visible. A service calling its own address directly is left out.

Response (`result`): `window`, `hosts[]`, `services[]`, `edges[]`, and `truncated` when more than 5000 edges were found. The shape is the contract the server reads.

To see what the agent would return without a relay, run it against the store directly:

```bash
nudgebee-forager servicemap --url http://127.0.0.1:9090 --window 15m
```

## MCP Proxy (`mcp-proxy`)

Forwards JSON-RPC requests to MCP (Model Context Protocol) servers. Supports three transports:

| Transport | How it works |
|-----------|-------------|
| `http` (default) | POST JSON-RPC to server URL |
| `stdio` | Spawn process, write to stdin, read from stdout |
| `sse` | POST to SSE endpoint, parse `data:` lines from event stream |

**Config (http/sse):** `transport`, `url`, `auth_type`
**Config (stdio):** `transport`, `command`, `args`, `env`, `working_dir`
**Auth types:** `basic`, `bearer`, `custom_header`, `api_key`
**Creds (api_key):** `api_key_name`, `api_key_value`, `api_key_location` (`header` or `query`)

### http/sse session handling

- Opens an MCP session with the `initialize` handshake (plus `notifications/initialized`) and sends `Mcp-Session-Id` on later requests; servers that return no session id are used sessionless
- One upstream session per `session_id` request param, so concurrent conversations don't share state on stateful servers (browser, shell, database); requests without `session_id` share one session
- Sessions close after 30 min idle (each use extends it) and on proxy close, via a best-effort HTTP `DELETE`
- A `404` for a sent session (server restarted or expired it) re-initializes and retries once
- Replies framed as SSE are unwrapped to the JSON-RPC payload
- Redirects are followed only to the same scheme, host and port as the request that started them (the MCP `url`, or the OAuth token URL), or to that server's `https://` upgrade (same port, or 80 to 443), because every request carries the datasource's credentials; a redirect to another host or port, or a downgrade to `http://`, fails the request

### Connection test (http/sse)

When Nudgebee sends `connection_test: true`, the pre-save test makes the `initialize` handshake within 15 s and ends the session it opened. It fails when the server cannot be reached, answers 401/403 (`bad_credentials`), answers 5xx, or replies with something that is not a JSON-RPC result. A server that refuses `initialize` another way (a 4xx, or a JSON-RPC error) is asked for `tools/list` instead, because requests to such a server are sent without a session.

The result carries `checked`: false when no request was made (not asked for, or a stdio server, which is not started for a test), and when a 401/403 proves nothing because the credentials are kept on the agent (`credential_source: local`).

### stdio transport details

- Lazy-starts the subprocess on first request
- Requests are serialized (mutex) since stdio is single-channel
- JSON-RPC messages are newline-delimited
- Process lifecycle: SIGTERM → 5s grace → SIGKILL
- Stderr is captured and logged
- Health check: `Signal(0)` to verify process is alive
- One process per datasource, shared by all callers: `session_id` does not isolate state on stdio

## MongoDB Proxy (`mongo-proxy`)

Connects via MongoDB driver. Executes commands on specified databases.

**Config:** `host`, `port`, `database`
**Creds:** `username`, `password`

## Redis Proxy (`redis-proxy`)

Connects via go-redis. Executes Redis commands, parses responses.

`redis_command` takes `command` (the command name) and `args`, and runs read commands only:
strings, hashes, lists, sets, sorted sets and streams, plus `INFO`, `DBSIZE`, `PING` and
similar. `CLIENT`, `CLUSTER`, `MEMORY`, `OBJECT`, `SLOWLOG` and `XINFO` run only with a
subcommand that reads. `CONFIG` is refused because `CONFIG GET` can return the password. The
full list is `readOnlyCommands` in `pkg/proxy/redis/proxy.go`.

**Config:** `host`, `port`
**Creds:** `password`

## Kafka Proxy (`kafka-proxy`)

Connects via Sarama client. Lists topics, describes groups, fetches metadata.

**Config:** `brokers` (comma-separated)
**Creds:** `username`, `password`, `mechanism` (PLAIN/SCRAM)

## SSH Proxy (`ssh-proxy`)

Establishes SSH connection. Executes commands remotely.

**Config:** `host`, `port`
**Creds:** `username`, `password` or `private_key`
