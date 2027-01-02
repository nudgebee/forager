# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- A database or Redis result over 32 MiB now fails with `error_code` `response_too_large`, and the
  forager stops reading it at the limit. Before, it held the whole result in memory, and the relay
  by default discarded it anyway. The size is that of the JSON sent back, in which a binary value
  can take up to six times its own size. A ClickHouse query also fails when the server sends more
  than 64 MiB for it, even if `max_rows` would keep less: add a `LIMIT` or select fewer columns.
  MySQL and SQL Server connections have the same 64 MiB limit. A change whose result is over a
  limit is stopped and reported as failed, and the error says that some or all of its changes may
  have been saved.
- A `read_only` query that reaches `max_rows` now returns at once. Before, the reply waited until
  the database had sent all the remaining rows.
- A database driver that crashes on a query now fails that query, not the whole forager.
- Testing a database or Redis connection now stops soon after the caller gives up, even if the
  server never answers.
- A query result with a value JSON cannot hold, such as `NaN`, now fails with an error. Before, it
  came back as an empty reply marked successful.
- Database and Redis datasources can no longer connect to cloud metadata or link-local addresses,
  such as `169.254.169.254`, as HTTP and MCP datasources already could not. For Oracle, a host
  name that does not resolve is refused as well. The NAT64 form of such an address
  (`64:ff9b::a9fe:a9fe`) is refused for every kind of datasource.
- `db_query` with `read_only: true` on MySQL and MariaDB now runs only a query that starts with
  `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN`, `TABLE` or `VALUES`. Before, `DROP TABLE`,
  `CREATE USER` and others still ran, because they end the read-only transaction first, and so
  could a `CALL` or, on MariaDB, a `BEGIN NOT ATOMIC` block.
- `kafka_topic_offsets` no longer lets the broker create a topic that does not exist. It
  returns an error instead.
- When the relay refuses the agent's login (HTTP 401, 403 or 429), the wait between retries
  now grows to up to 5 minutes instead of 10 seconds, and the log says to check the access
  key and secret. Other connection failures are retried as quickly as before.
- `redis_command` runs more read commands, among them `HGET`, `HMGET`, `HKEYS`, `SISMEMBER`,
  `ZSCORE`, `LINDEX`, `XRANGE` and `PING`. `CLIENT`, `CLUSTER`, `MEMORY`, `OBJECT` and
  `SLOWLOG` now run only with a subcommand that reads, so `CLIENT KILL`, `CLUSTER RESET` and
  `SLOWLOG RESET` are refused. `HGETALL` and `MEMORY STATS` replies from Redis 6 and later are
  returned by every build.
- Testing an MCP server before it is saved can now contact it: when Nudgebee sends
  `connection_test: true`, the test makes the `initialize` handshake and fails when nothing
  answers, when the credentials are refused, or when the URL is not an MCP server. Before, any
  well-formed URL passed. The test result of an http-proxy or MCP datasource says whether a
  request proved the connection (`checked`).
- SSH host key algorithms are pinned to the key types known_hosts (or `host_key`) holds for
  the host. A known_hosts with only a host's ed25519 key, as OpenSSH writes it, no longer
  fails as a key mismatch because x/crypto negotiated ECDSA.
- Discovery: `pack_public_key` is optional. When it is set, packs must verify exactly as
  before; when it is not, packs in `pack_dir` load unsigned (still parsed and validated:
  positive version, kind, collectors, declared version matching the request and file name)
  and a warning is logged once. A request still cannot carry a pack. `discovery_inventory`
  is advertised whenever SSH credentials are configured, and health no longer lists
  `pack_public_key` as missing. `inventory --pack-key` is optional to match.

### Added

- `db_query` with `read_only: true` now works on ClickHouse, which refused it before. The query
  must start with `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN` or `EXISTS`, and runs
  with ClickHouse's `readonly = 1` setting, unless the login is read-only already. A read with a
  `SETTINGS` clause, or from most table functions, such as `file()` and `url()`, is refused too.
- `read_only` for a datasource in the agent's own config file. With `read_only: true`, every
  PostgreSQL and MySQL query runs in a read-only transaction, ClickHouse runs only
  reads, and `db_execute` is refused for every database. The value, `true` or `false`,
  is reported to Nudgebee with the datasource, and a push cannot change it. The forager does not
  start with any other value, or with an empty one. For a type the forager cannot fully hold to
  it, a warning is logged at start. Without the line, nothing changes.
- A config push that names a datasource of the agent's own config file (`local:` ids) is refused
  with `error_code` `local_datasource` instead of replacing that datasource.
- Local datasource types `argocd` and `rabbitmq` on the http proxy, so Argo CD and the
  RabbitMQ management API on a private network can be reached with no Kubernetes agent.
  They are read-only, and forager enforces that itself:
  - only `GET` and `HEAD` are sent;
  - for Argo CD, `stream` paths and `refresh` / `follow` query parameters are refused,
    checked after decoding;
  - replies are capped at 8 MiB;
  - a pushed `probe` must pass the same rule, or the datasource fails to configure.

  Each type has a health check that needs a working credential: RabbitMQ
  `GET /api/whoami`, Argo CD `GET /api/v1/session/userinfo` with `loggedIn: true`.
  Refused requests and oversized replies carry `error_code` `request_refused` and
  `response_too_large`.

- Content pack `linux-inventory-v3.yaml`: v2 plus `cpu-arch`, `cpu-flags` and `processes`
  (process names and boolean or numeric JVM `-XX:` flags, filtered on the host). It is a
  release asset; installers still fetch v2, so sign it and place it in `pack_dir` to use it.
- Datasource metadata is reported again after a config push, not only when the agent
  connects, so the server sees a pushed discovery datasource's scope (and sweeps it)
  without waiting for a reconnect.
- `install.sh` and `install-macos.sh` set up VM discovery on a new install: the primary
  interface's subnet (narrowed to the host's /24 when wider than /22), an ed25519 key for
  the agent, the example content pack, and a `discovery` datasource with
  `host_key_policy: accept-new` (`ssh_access` only when `NB_SIGNING_PUBLIC_KEY` is set).
  They print the key and the `ssh-copy-id` command for each VM. Upgrades leave the config
  alone. Settings: `NB_DISCOVERY=false`, `NB_DISCOVERY_CIDR` (at most a /22),
  `NB_SSH_USER`, `NB_DISCOVERY_NAME`, `NB_PACK_URL`; `NB_PREFIX` and `NB_CONFIG_ONLY` for
  testing the config generation without root.
- `host_key_policy` for the discovery and ssh proxies (and the `ssh_access` sibling):
  `strict` (default, as before) or `accept-new`, which records the key of a host
  `known_hosts_file` / `known_hosts` has no entry for (creating the file 0600 if missing)
  and still refuses a changed key. known_hosts is re-read when it changes, so learned or
  added keys need no restart. Settable from local YAML (`discovery.host_key_policy`; for an
  ssh datasource, `known_hosts` and `host_key_policy`) and `inventory --host-key-policy`.
  Server-pushed config cannot set it: `accept-new` writes to `known_hosts_file`, so it stays
  an operator decision on the host.
- `http-proxy` credential probes can be a POST with a fixed JSON `body` (`probe.method`,
  `probe.body`), for providers whose credential check is a POST, such as Dynatrace's
  DQL `query:verify`. A probe without a method is a GET, as before. A JSON body that does
  not parse is refused at configure time.
- `db_query` takes `read_only: true`, which runs the statement in a read-only transaction
  (`BEGIN READ ONLY` on PostgreSQL, `START TRANSACTION READ ONLY` on MySQL) so the database
  itself refuses a write, and echoes `read_only: true` in the response. Other database types
  refuse the parameter rather than run the statement read-write. Without it, `db_query` behaves
  as before.
- `vm_service_map` action on `http-proxy` Prometheus datasources: builds the service map of a
  VM fleet — the active systemd units and containers on each host, and requests/errors/latency/
  bytes per call between them — from node-agent series, with a fixed query set. A destination is
  resolved to the host and service listening on it. Also available offline as
  `nudgebee-forager servicemap --url ...`.
- Prometheus datasources: health check now requires a 2xx from `/-/ready`
  (fallback `/api/v1/status/buildinfo`) instead of treating any status below
  500 as healthy.
- `http-proxy` TLS material for customer-run stores: `ca_cert`, and
  `client_cert`/`client_key` for mTLS (also as `*_file` paths), plus
  `max_response_bytes`. `tls_skip_verify`, `follow_redirects` and
  `max_response_bytes` can now be set from local YAML.
- Error responses carry a machine-readable `error_code`
  (`datasource_not_found`, `upstream_unreachable`, `ambiguous_datasource`) so
  the server can retry on another forager when several share an account.
- Health reports include `reachable`, `latency_ms` and `last_success`, and a
  report is sent right after each `datasource_config_sync`.
- OpenSSF Scorecard workflow (`scorecard.yml`) publishing results to the
  OpenSSF API, plus a Scorecard badge in the README.
- CodeQL static analysis workflow (`codeql.yml`) for Go.
- `govulncheck` job in CI to flag known vulnerabilities in dependencies.
- Release artifacts now ship a `checksums.txt` with a keyless cosign
  signature (`checksums.txt.bundle`) so downloads can be verified.
- Native Go fuzz tests for the signing package: public-key parsing,
  canonical-JSON normalization, and signature envelope verification.

### Changed
- Container image now builds and runs on Red Hat UBI 9 (`ubi9/go-toolset` builder with the
  official Go toolchain, `ubi9-minimal` runtime) instead of `golang`/`debian`, to meet Red Hat
  chart certification. The runtime user stays uid/gid 999, so existing `/data` volumes keep
  working; `USER` is now numeric.
- A request without `datasource_id` now fails with `ambiguous_datasource`
  when more than one `http-proxy` datasource exists, instead of going to an
  arbitrary one.
- Pinned all GitHub Actions to full commit SHAs (Dependabot keeps the
  `# vX.Y.Z` comments and SHAs current).
- Pinned Dockerfile base images (`golang`, `debian`) by digest and
  `govulncheck` to a tagged version (OpenSSF Scorecard Pinned-Dependencies).
- Scoped workflow `GITHUB_TOKEN` permissions to least privilege: read-only
  at the top level, per-job escalation only where needed.

### Fixed
- A MySQL, SQL Server or ClickHouse datasource whose host is an IPv6 address connects to that
  address. Before, the port was read as part of the address, and the connection went to another one.
- A statement that returns no rows, such as `INSERT` or `ALTER TABLE`, sent to a ClickHouse
  datasource as `db_query` runs once and succeeds. Before, it ran up to three times and then
  failed with `driver: bad connection`, so one `INSERT` added its rows three times.
- A PostgreSQL datasource connects when its user, password or database name has a space or a
  backslash, or starts with a quote. Before, the connection failed, and with a space the error
  showed the part of the password after it. A value saved with quotes around it or with
  backslash escapes to work around this must now be saved as it really is.
- A reply over 64 KB from an MCP server that answers as an event stream is returned whole.
  Before, the call failed with `bufio.Scanner: token too long`.
- Go 1.26.12 and `golang.org/x/net` v0.64.0 (with `golang.org/x/crypto` v0.60.0), for GO-2026-7039,
  GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http`, `mime/multipart` and `x/net`.
- `mcp-proxy` no longer sends a datasource's credentials to another server: it follows a
  redirect only within the origin of the request that started it (or to that server's
  `https://` upgrade), where before a redirect to any host kept custom headers such as
  `X-API-Key`. A redirect that downgrades to `http://` or changes host or port now fails. It also gets the HTTP proxy's cloud
  metadata guard: it never connects to a metadata address, and refuses a `url` or
  `oauth_token_url` that names one.
- The agent's WebSocket connection to NudgeBee now masks its frames with a cryptographically
  random key (`gorilla/websocket` bumped past v1.5.3, GO-2026-6278). No tagged release carries
  the fix yet, so the module is pinned to the fixing commit.
- MCP proxy (http/sse): concurrent callers no longer share one upstream
  session. The proxy now runs the MCP `initialize` handshake, sends
  `Mcp-Session-Id`, keeps one session per `session_id` request param,
  closes idle sessions, and recovers when the server expires one.
  Streamable HTTP servers that require sessions now work through forager.

## [0.1.0] - 2026-05-23

### Added
- Initial public release.
- WebSocket client with auto-reconnect and Ed25519 message-signature
  verification.
- Datasource proxies: PostgreSQL, MySQL, MSSQL, ClickHouse, MongoDB,
  Redis, Kafka, SSH, HTTP, MCP (stdio / HTTP / SSE transports). Oracle
  is supported in the Docker image only (CGO + Oracle Instant Client).
- Secret backends: AWS Secrets Manager, GCP Secret Manager, Azure Key
  Vault, plus a local cloud-push credential store.
- Deployment artifacts: Helm chart, systemd unit, CloudFormation
  template, install scripts for Linux, macOS, and Windows.
- Docker images published to `ghcr.io/nudgebee/forager` (linux/amd64;
  multi-arch tracked as a follow-up once the Dockerfile picks Oracle
  Instant Client by `$TARGETARCH`).

[Unreleased]: https://github.com/nudgebee/forager/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nudgebee/forager/releases/tag/v0.1.0
