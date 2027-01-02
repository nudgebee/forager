package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	mssql "github.com/microsoft/go-mssqldb"

	"nudgebee/forager/pkg/proxy"
)

// Proxy is a generic database proxy supporting PostgreSQL, MySQL, MSSQL, ClickHouse, and Oracle.
type Proxy struct {
	configMu  sync.Mutex // serialises ConfigureContext, which connects without holding mu
	mu        sync.RWMutex
	pool      *sql.DB
	closed    bool
	dbType    string
	config    Config
	configRaw map[string]any
	creds     map[string]string
	readOnly  bool
	// localReadOnly is read_only: true in the agent's own config file. It holds
	// for db_query too, whatever a message says. The pushed read_only above does
	// not: Nudgebee has it on by default and sends its own value with each query.
	localReadOnly bool
	// limitHits counts the reads refused at maxReplyRead (see readLimitHit).
	limitHits atomic.Int64
	logger    *slog.Logger
}

// Config holds database connection parameters.
type Config struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Database    string `json:"database"`
	SSLMode     string `json:"ssl_mode"`
	TLSEnabled  bool   `json:"tls_enabled"`
	MaxOpen     int    `json:"max_open_connections"`
	MaxIdle     int    `json:"max_idle_connections"`
	MaxLifetime int    `json:"max_lifetime_sec"`
}

// address is the host and port. An IPv6 address needs brackets: without them its last
// part reads as the port.
func (c Config) address() string {
	if net.ParseIP(c.Host) != nil {
		return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	}
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// New creates a new DB proxy.
func New(dbType string, logger *slog.Logger) *Proxy {
	return &Proxy{
		dbType: dbType,
		logger: logger,
	}
}

func (p *Proxy) Type() string { return "db-proxy" }

func (p *Proxy) Configure(config map[string]any, creds map[string]string) error {
	return p.ConfigureContext(context.Background(), config, creds)
}

// ConfigureContext is Configure, giving up when ctx ends or after 10 seconds.
func (p *Proxy) ConfigureContext(ctx context.Context, config map[string]any, creds map[string]string) error {
	p.configMu.Lock()
	defer p.configMu.Unlock()

	dsn, driverName, cfg, err := p.applyConfig(config, creds)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	pool, err := openPool(ctx, p.dbType, dsn, cfg.Host, func() { p.limitHits.Add(1) })
	if err != nil {
		return fmt.Errorf("opening db: %w", err)
	}

	pool.SetMaxOpenConns(cfg.MaxOpen)
	pool.SetMaxIdleConns(cfg.MaxIdle)
	pool.SetConnMaxLifetime(time.Duration(cfg.MaxLifetime) * time.Second)

	// Test connection using a lightweight query. This avoids driver-specific
	// issues with PingContext and validates the full connection path.
	if err := probe(ctx, pool, p.dbType); err != nil {
		_ = pool.Close()
		if p.dbType == "oracle" {
			p.logger.Error("oracle connection probe failed",
				"host", cfg.Host, "port", cfg.Port,
				"database", cfg.Database,
				"driver", driverName,
				"dsn_query", dsnQueryParams(dsn),
				"err", err,
			)
		}
		return fmt.Errorf("connection test failed: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = pool.Close()
		return errClosed
	}
	p.pool = pool
	p.logger.Info("database connection established",
		"type", p.dbType,
		"host", cfg.Host,
		"port", cfg.Port,
		"database", cfg.Database,
	)
	return nil
}

var errClosed = errors.New("db proxy is closed")

// applyConfig closes the current pool, stores the new configuration and returns
// what is needed to connect with it.
func (p *Proxy) applyConfig(config map[string]any, creds map[string]string) (dsn, driverName string, cfg Config, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return "", "", cfg, errClosed
	}

	// Close existing pool
	if p.pool != nil {
		_ = p.pool.Close()
		p.pool = nil
	}

	// Parse config
	configJSON, _ := json.Marshal(config)
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return "", "", cfg, fmt.Errorf("parsing db config: %w", err)
	}

	// Apply default port based on db type
	if cfg.Port == 0 {
		switch p.dbType {
		case "postgresql":
			cfg.Port = 5432
		case "mysql":
			cfg.Port = 3306
		case "mssql":
			cfg.Port = 1433
		case "clickhouse":
			cfg.Port = 9000
		case "oracle":
			cfg.Port = 1521
		}
	}

	// Apply defaults
	if cfg.MaxOpen == 0 {
		cfg.MaxOpen = 5
	}
	if cfg.MaxIdle == 0 {
		cfg.MaxIdle = 2
	}
	if cfg.MaxLifetime == 0 {
		cfg.MaxLifetime = 300
	}

	p.config = cfg
	p.configRaw = config
	p.creds = creds

	if v, ok := config["read_only"].(bool); ok {
		p.readOnly = v
	}
	p.localReadOnly, _ = config["local_read_only"].(bool)

	dsn, driverName, err = p.buildDSN()
	if err != nil {
		return "", "", cfg, fmt.Errorf("building DSN: %w", err)
	}
	return dsn, driverName, cfg, nil
}

func (p *Proxy) HandleRequest(ctx context.Context, req *proxy.ActionRequest) (resp *proxy.ActionResponse, err error) {
	// A driver that panics on one reply must not take the whole process down.
	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("database driver panic", "action", req.Action, "panic", r, "stack", string(debug.Stack()))
			resp, err = nil, fmt.Errorf("database driver panic: %v", r)
		}
	}()

	p.mu.RLock()
	pool := p.pool
	p.mu.RUnlock()

	if pool == nil {
		return nil, fmt.Errorf("database not configured")
	}

	switch req.Action {
	case "db_query":
		return p.handleQuery(ctx, pool, req)
	case "db_execute":
		return p.handleExecute(ctx, pool, req)
	case "db_metadata":
		return p.handleMetadata(ctx, pool, req)
	default:
		return nil, fmt.Errorf("unknown db action: %s", req.Action)
	}
}

func (p *Proxy) HealthCheck(ctx context.Context) error {
	p.mu.RLock()
	pool := p.pool
	p.mu.RUnlock()

	if pool == nil {
		return fmt.Errorf("database not configured")
	}
	return safeProbe(ctx, pool, p.dbType)
}

func (p *Proxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.closed = true
	if p.pool != nil {
		err := p.pool.Close()
		p.pool = nil
		return err
	}
	return nil
}

func probeQuery(dbType string) string {
	switch dbType {
	case "oracle":
		return "SELECT 1 FROM dual"
	case "mssql":
		return "SELECT 1"
	default:
		return "SELECT 1"
	}
}

// probe is safeProbe that returns soon after ctx ends. The ClickHouse driver, for
// one, ignores ctx while it waits for the server's hello. The attempt left behind
// ends at the driver's own timeout, and the closed pool drops its connection.
func probe(ctx context.Context, pool *sql.DB, dbType string) error {
	done := make(chan error, 1)
	go func() { done <- safeProbe(ctx, pool, dbType) }()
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

// safeProbe validates the connection by running a lightweight query,
// recovering from any driver panics (e.g. go-ora nil-pointer dereference).
func safeProbe(ctx context.Context, pool *sql.DB, dbType string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("driver panic: %v\n%s", r, debug.Stack())
		}
	}()
	row := pool.QueryRowContext(ctx, probeQuery(dbType))
	var n int
	return row.Scan(&n)
}

func (p *Proxy) buildDSN() (string, string, error) {
	username := p.creds["username"]
	password := p.creds["password"]

	switch p.dbType {
	case "postgresql":
		sslMode := p.config.SSLMode
		if sslMode == "" {
			sslMode = "disable"
		}
		dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
			p.config.Host, p.config.Port, quotePostgresValue(username), quotePostgresValue(password),
			quotePostgresValue(p.config.Database), sslMode)
		return dsn, "pgx", nil

	case "mysql":
		tls := ""
		if p.config.TLSEnabled {
			tls = "?tls=true"
		}
		dsn := fmt.Sprintf("%s:%s@tcp(%s)/%s%s",
			username, password, p.config.address(), p.config.Database, tls)
		return dsn, "mysql", nil

	case "mssql":
		q := url.Values{}
		q.Set("database", p.config.Database)
		if p.config.TLSEnabled {
			q.Set("encrypt", "true")
		} else {
			q.Set("encrypt", "disable")
		}
		u := &url.URL{
			Scheme:   "sqlserver",
			User:     url.UserPassword(username, password),
			Host:     p.config.address(),
			RawQuery: q.Encode(),
		}
		return u.String(), "sqlserver", nil

	case "clickhouse":
		q := url.Values{}
		if username != "" {
			q.Set("username", username)
		}
		if password != "" {
			q.Set("password", password)
		}
		if p.config.Database != "" {
			q.Set("database", p.config.Database)
		}
		if p.config.TLSEnabled {
			q.Set("secure", "true")
		}
		u := &url.URL{
			Scheme:   "clickhouse",
			Host:     p.config.address(),
			RawQuery: q.Encode(),
		}
		return u.String(), "clickhouse", nil

	case "oracle":
		return buildOracleDSN(p.config.Host, p.config.Port, p.config.Database, username, password, p.configRaw)

	default:
		return "", "", fmt.Errorf("unsupported database type: %s", p.dbType)
	}
}

// quotePostgresValue quotes a value of a keyword/value connection string. Unquoted, a
// space ends the value, a backslash is dropped, and an empty one takes the next option.
// The whitespace around a value goes, as it did unquoted: stored secrets often end in a newline.
func quotePostgresValue(v string) string {
	v = strings.Trim(v, " \t\n\r\v\f")
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// dsnQueryParams extracts query parameters from a DSN URL for logging (no credentials).
func dsnQueryParams(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return ""
	}
	return u.RawQuery
}

// sanitizeQuery strips CLI tool wrapping that callers may send.
// Known formats (produced by llm-server/runbook-server):
//   - psql [flags] -c "\copy (SQL) TO stdout WITH CSV HEADER"
//   - psql [flags] -c "SQL"
//   - mariadb [flags] -e "SQL"
//   - sqlcmd [flags] -Q "SQL"
//   - echo "SQL" | sqlplus [flags]
//   - sqlplus [flags] <<< "SQL"
//
// If the query doesn't match these patterns it is returned unchanged.
func sanitizeQuery(query string) string {
	q := strings.TrimSpace(query)
	lower := strings.ToLower(q)

	// Detect psql wrapping
	if strings.HasPrefix(lower, "psql") {
		arg := extractFlagArg(q, lower, " -c ")
		if arg == "" {
			return q
		}

		// \copy (SQL) TO stdout ...
		lowerArg := strings.ToLower(arg)
		if strings.HasPrefix(lowerArg, "\\copy") {
			open := strings.Index(arg, "(")
			if open < 0 {
				return q
			}
			// Find matching closing paren — scan from end for ") TO"
			closeMark := strings.LastIndex(strings.ToUpper(arg), ") TO")
			if closeMark <= open {
				return q
			}
			return strings.TrimSpace(arg[open+1 : closeMark])
		}

		// Plain: psql -c "SELECT ..."
		return arg
	}

	// Detect mariadb/mysql wrapping
	if strings.HasPrefix(lower, "mariadb") || strings.HasPrefix(lower, "mysql") {
		arg := extractFlagArg(q, lower, " -e ")
		if arg == "" {
			return q
		}
		return arg
	}

	// Detect sqlcmd wrapping: sqlcmd [flags] -Q "SQL"
	if strings.HasPrefix(lower, "sqlcmd") {
		arg := extractFlagArg(q, lower, " -q ")
		if arg == "" {
			return q
		}
		return arg
	}

	// Detect pipe to sqlplus: echo "SQL" | sqlplus [flags]
	if pipeIdx := strings.Index(lower, "| sqlplus"); pipeIdx >= 0 {
		prefix := strings.TrimSpace(q[:pipeIdx])
		lowerPrefix := strings.ToLower(prefix)
		if strings.HasPrefix(lowerPrefix, "echo ") {
			return stripQuotes(strings.TrimSpace(prefix[5:]))
		}
		return q
	}

	// Detect sqlplus wrapping: sqlplus [flags] -Q "SQL" or sqlplus [flags] <<< "SQL"
	// The -Q flag is a convention used by the workspace shim (real sqlplus
	// doesn't have -Q). Forager receives this from the workspace proxy path.
	if strings.HasPrefix(lower, "sqlplus") {
		arg := extractFlagArg(q, lower, " -q ")
		if arg != "" {
			// Strip trailing semicolons — go-ora rejects them
			return strings.TrimRight(arg, "; \t\n")
		}
		if hereIdx := strings.Index(q, "<<<"); hereIdx >= 0 {
			return stripQuotes(strings.TrimSpace(q[hereIdx+3:]))
		}
		return q
	}

	return q
}

// extractFlagArg extracts the quoted or unquoted argument following a CLI flag
// (e.g. -c or -e). It properly handles single/double-quoted arguments without
// greedily consuming subsequent flags. Returns "" if the flag is not found.
func extractFlagArg(original, lowered, flag string) string {
	idx := strings.Index(lowered, flag)
	if idx < 0 {
		return ""
	}
	argPart := strings.TrimSpace(original[idx+len(flag):])
	if len(argPart) == 0 {
		return ""
	}

	// Quoted argument: find the matching closing quote
	if argPart[0] == '"' {
		end := strings.Index(argPart[1:], "\"")
		if end < 0 {
			return "" // unclosed quote
		}
		return argPart[1 : end+1]
	}
	if argPart[0] == '\'' {
		// Handle shell-escaped single quotes: 'arg with '\''embedded'\'' quotes'
		// The pattern '\'' means: end quote, literal ', start new quote.
		// We reassemble by joining segments split on '\'' until we find a
		// closing single quote that isn't followed by \'.
		inner := argPart[1:] // skip leading '
		var result strings.Builder
		for {
			end := strings.Index(inner, "'")
			if end < 0 {
				return "" // unclosed quote
			}
			result.WriteString(inner[:end])
			rest := inner[end+1:]
			// Check if this is a shell-escaped quote: '\'' (the rest starts with \')
			if strings.HasPrefix(rest, "\\''") {
				result.WriteByte('\'')
				inner = rest[3:] // skip \\'
				continue
			}
			// Real closing quote
			return result.String()
		}
	}

	// Unquoted: take the first space-delimited token
	fields := strings.Fields(argPart)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// stripQuotes removes a matching pair of surrounding single or double quotes.
func stripQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func (p *Proxy) handleQuery(ctx context.Context, pool *sql.DB, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	start := time.Now()

	query, _ := req.Params["query"].(string)
	if query == "" {
		return nil, fmt.Errorf("missing query parameter")
	}

	query = sanitizeQuery(query)

	// Apply timeout
	timeoutMs := 30000
	if v, ok := req.Params["timeout_ms"].(float64); ok && v > 0 {
		timeoutMs = int(v)
		if timeoutMs > 120000 {
			timeoutMs = 120000
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	// Max rows
	maxRows := 10000
	if v, ok := req.Params["max_rows"].(float64); ok && v > 0 {
		maxRows = int(v)
	}

	// Extract positional params
	var args []any
	if params, ok := req.Params["params"].([]any); ok {
		args = params
	}

	// read_only asks the DATABASE to refuse writes, rather than trusting the
	// caller's own statement filter. Checked before the pool is touched, so a
	// type that cannot honour it fails closed instead of running read-write.
	readOnly, _ := req.Params["read_only"].(bool)
	if readOnly && !supportsReadOnly(p.dbType) {
		return nil, fmt.Errorf("read_only is not supported for %s datasources", p.dbType)
	}
	if p.localReadOnly && supportsReadOnly(p.dbType) {
		readOnly = true
	}
	if readOnly && p.dbType == "mysql" && !mysqlReads[firstWord(query, false)] {
		return nil, p.explainReadOnly(errNotAMySQLRead)
	}
	if readOnly && p.dbType == "clickhouse" && !isClickHouseRead(query) {
		return nil, p.explainReadOnly(errNotAClickHouseRead)
	}

	// A change that is stopped may have been saved already, in whole or in part.
	tooLarge := proxy.ErrResultTooLarge
	if !readOnly && !mysqlReads[firstWord(query, false)] {
		tooLarge = errCutOff
	}

	hits := p.limitHits.Load()
	var rows *sql.Rows
	var err error
	if readOnly && p.dbType != "clickhouse" {
		// A transaction, not SET SESSION: the setting ends with it, so a pooled
		// connection never carries it into the next caller's query. Rolled back
		// rather than committed — there is nothing to keep. Deferred before
		// rows.Close below, so it runs after it.
		tx, txErr := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if txErr != nil {
			return nil, fmt.Errorf("starting read-only transaction: %w", txErr)
		}
		defer func() { _ = tx.Rollback() }()
		rows, err = tx.QueryContext(ctx, query, args...)
	} else if p.dbType == "clickhouse" {
		conn, connErr := pool.Conn(ctx)
		if connErr != nil {
			return nil, fmt.Errorf("query execution failed: %w", connErr)
		}
		// Deferred before rows.Close below, so it runs after it.
		defer func() { _ = conn.Close() }()
		if readOnly {
			if ctx, err = clickHouseReadOnly(ctx, conn); err != nil {
				return nil, fmt.Errorf("query execution failed: %w", err)
			}
		}
		rows, err = conn.QueryContext(ctx, query, args...)
		// The driver returns the bare io.EOF for a statement that ended without
		// a result, such as an INSERT, and a wrapped one for a broken connection.
		if err == io.EOF {
			// It may have been a SET or USE, which the next caller must not get:
			// database/sql closes a connection whose Raw callback returns this.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			result := map[string]any{
				"columns": []any{}, "rows": nil, "row_count": 0, "duration_ms": time.Since(start).Milliseconds(),
			}
			if readOnly {
				result["read_only"] = true
			}
			data, _ := json.Marshal(result)
			return &proxy.ActionResponse{StatusCode: 200, Data: string(data)}, nil
		}
	} else {
		rows, err = pool.QueryContext(ctx, query, args...)
	}
	if p.readLimitHit(err, hits) {
		return nil, tooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("query execution failed: %w", p.explainReadOnly(err))
	}
	defer func() { _ = rows.Close() }()

	// Get column info
	colTypes, err := rows.ColumnTypes()
	if err != nil {
		return nil, fmt.Errorf("getting column types: %w", err)
	}

	columns := make([]map[string]any, len(colTypes))
	typeNames := make([]string, len(colTypes))
	for i, ct := range colTypes {
		typeNames[i] = ct.DatabaseTypeName()
		nullable, _ := ct.Nullable()
		columns[i] = map[string]any{
			"name":     ct.Name(),
			"type":     ct.DatabaseTypeName(),
			"nullable": nullable,
		}
	}

	// Each row is encoded as it is read, so that a large result is refused before
	// it fills the memory.
	var out strings.Builder
	columnsJSON, err := json.Marshal(columns)
	if err != nil {
		return nil, fmt.Errorf("encoding columns: %w", err)
	}
	out.WriteString(`{"columns":`)
	out.Write(columnsJSON)
	out.WriteString(`,"rows":`)

	scanBuf := make([]any, len(colTypes))
	scanPtrs := make([]any, len(colTypes))
	for i := range scanBuf {
		scanPtrs[i] = &scanBuf[i]
	}

	rowCount := 0
	stopped := false
	for rows.Next() {
		if rowCount >= maxRows {
			// Closing the rows of a live query reads the rest of them first.
			// Only a read is cancelled: a write is reported as done, so it must
			// run to its end.
			if readOnly {
				stopped = true
				cancel()
			}
			break
		}
		if err := rows.Scan(scanPtrs...); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		textifyRow(scanBuf, typeNames)
		row, err := proxy.EncodeResult(scanBuf)
		if errors.Is(err, proxy.ErrResultTooLarge) || out.Len()+len(row) > proxy.MaxResultBytes {
			// A write is cancelled too: it is reported as failed, so it should be
			// undone where that is still possible.
			cancel()
			return nil, tooLarge
		}
		if err != nil {
			return nil, fmt.Errorf("encoding row %d: %w", rowCount+1, err)
		}
		if rowCount == 0 {
			out.WriteByte('[')
		} else {
			out.WriteByte(',')
		}
		out.Write(row)
		rowCount++
	}
	if err := rows.Err(); err != nil && !stopped {
		if p.readLimitHit(err, hits) {
			return nil, tooLarge
		}
		return nil, fmt.Errorf("row iteration error: %w", p.explainReadOnly(err))
	}
	// Closing the rows reads what is left of the reply. When that is over the limit
	// the connection ends, and with it a CALL that is still making changes.
	if tooLarge == errCutOff && p.readLimitHit(rows.Close(), hits) {
		return nil, errCutOff
	}

	if rowCount == 0 {
		out.WriteString("null")
	} else {
		out.WriteByte(']')
	}
	fmt.Fprintf(&out, `,"row_count":%d,"duration_ms":%d`, rowCount, time.Since(start).Milliseconds())
	// Echoed so a caller can tell an agent that enforced read_only from an older
	// one that ignored the parameter.
	if readOnly {
		out.WriteString(`,"read_only":true`)
	}
	out.WriteByte('}')

	return &proxy.ActionResponse{
		StatusCode: 200,
		Data:       out.String(),
	}, nil
}

// errCutOff is for a statement that may have changed something before it was stopped.
var errCutOff = fmt.Errorf("the statement was stopped, but some or all of its changes may have been saved: %w", proxy.ErrResultTooLarge)

// readLimitHit reports whether err, from a query that began when limitHits was hits,
// comes from a reply over the limit. The MySQL and SQL Server drivers hide the
// connection's own error, so for them it goes by the count.
func (p *Proxy) readLimitHit(err error, hits int64) bool {
	if isTooLarge(err) {
		return true
	}
	if err == nil || p.limitHits.Load() == hits {
		return false
	}
	var fromServer mssql.Error
	return errors.Is(err, mysql.ErrInvalidConn) || (p.dbType == "mssql" && !errors.As(err, &fromServer))
}

// isTooLarge reports whether the connection refused to read more (see openPool).
func isTooLarge(err error) bool {
	var pgTooLong *pgproto3.ExceededMaxBodyLenErr
	return errors.Is(err, proxy.ErrResultTooLarge) || errors.As(err, &pgTooLong)
}

// supportsReadOnly reports whether the server of dbType can be made to refuse a
// change for one query. pgx turns sql.TxOptions{ReadOnly: true} into BEGIN READ
// ONLY and go-sql-driver/mysql into START TRANSACTION READ ONLY; ClickHouse has
// a setting. MySQL and ClickHouse also need the check of the first word. The
// others are refused rather than run read-write.
func supportsReadOnly(dbType string) bool {
	return dbType == "postgresql" || dbType == "mysql" || dbType == "clickhouse"
}

// localReadOnlyNote says where the rule comes from when a change is refused
// because of the agent's own config file: nothing on the Nudgebee side shows it.
const localReadOnlyNote = "(read_only: true is set for this datasource in the agent's own config file)"

// explainReadOnly adds localReadOnlyNote when a query was refused because of that
// file.
func (p *Proxy) explainReadOnly(err error) error {
	if !p.localReadOnly {
		return err
	}
	var pgErr *pgconn.PgError
	var myErr *mysql.MySQLError
	var chErr *clickhouse.Exception
	if errors.Is(err, errNotAMySQLRead) || errors.Is(err, errNotAClickHouseRead) ||
		(errors.As(err, &pgErr) && pgErr.Code == "25006") || (errors.As(err, &myErr) && myErr.Number == 1792) ||
		(errors.As(err, &chErr) && chErr.Code == 164) {
		return fmt.Errorf("%w %s", err, localReadOnlyNote)
	}
	return err
}

// binaryTypeMarkers are fragments of a database type name that hold bytes, not
// text. Their values stay []byte, which encoding/json writes as base64.
var binaryTypeMarkers = []string{"BINARY", "BLOB", "BIT", "BYTEA", "IMAGE", "GEOMETRY", "GEOGRAPHY", "UNIQUEIDENTIFIER", "ROWVERSION"}

// textifyRow turns the []byte values of text columns into strings. The MySQL
// driver returns every text, decimal and date value as []byte when scanned into
// an any, and encoding/json would encode each as base64; pgx and go-mssqldb
// already return strings. A value that is not valid UTF-8 stays as bytes.
func textifyRow(row []any, typeNames []string) {
	for i, v := range row {
		b, ok := v.([]byte)
		if !ok || i >= len(typeNames) || !utf8.Valid(b) {
			continue
		}
		name := strings.ToUpper(typeNames[i])
		binary := false
		for _, m := range binaryTypeMarkers {
			if strings.Contains(name, m) {
				binary = true
				break
			}
		}
		if !binary {
			row[i] = string(b)
		}
	}
}

func (p *Proxy) handleExecute(ctx context.Context, pool *sql.DB, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	if p.localReadOnly {
		return nil, fmt.Errorf("datasource is read-only, execute not allowed %s", localReadOnlyNote)
	}
	if p.readOnly {
		return nil, fmt.Errorf("datasource is read-only, execute not allowed")
	}

	start := time.Now()

	statement, _ := req.Params["statement"].(string)
	if statement == "" {
		return nil, fmt.Errorf("missing statement parameter")
	}

	var args []any
	if params, ok := req.Params["params"].([]any); ok {
		args = params
	}

	hits := p.limitHits.Load()
	result, err := pool.ExecContext(ctx, statement, args...)
	if p.readLimitHit(err, hits) {
		return nil, errCutOff
	}
	if err != nil {
		return nil, fmt.Errorf("execute failed: %w", err)
	}

	affected, _ := result.RowsAffected()
	data, _ := json.Marshal(map[string]any{
		"affected_rows": affected,
		"duration_ms":   time.Since(start).Milliseconds(),
	})

	return &proxy.ActionResponse{
		StatusCode: 200,
		Data:       string(data),
	}, nil
}

func (p *Proxy) handleMetadata(ctx context.Context, pool *sql.DB, req *proxy.ActionRequest) (*proxy.ActionResponse, error) {
	metadataType, _ := req.Params["metadata_type"].(string)

	var query string
	var args []any

	// ph returns the placeholder for the nth parameter (1-indexed) for the current DB driver.
	ph := func(n int) string {
		switch p.dbType {
		case "postgresql":
			return fmt.Sprintf("$%d", n)
		case "oracle":
			return fmt.Sprintf(":%d", n)
		case "mssql":
			return fmt.Sprintf("@p%d", n)
		default: // mysql, clickhouse
			return "?"
		}
	}

	switch p.dbType {
	case "postgresql":
		switch metadataType {
		case "schemas":
			query = "SELECT schema_name FROM information_schema.schemata ORDER BY schema_name"
		case "tables":
			schemaFilter := "public"
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			query = fmt.Sprintf("SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = %s ORDER BY table_name", ph(1))
			args = []any{schemaFilter}
		case "columns":
			tableName, _ := req.Params["table_name"].(string)
			schemaFilter := "public"
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			query = fmt.Sprintf("SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position", ph(1), ph(2))
			args = []any{schemaFilter, tableName}
		default:
			return nil, fmt.Errorf("unknown metadata_type: %s", metadataType)
		}
	case "mysql":
		switch metadataType {
		case "schemas":
			query = "SELECT SCHEMA_NAME as schema_name FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME"
		case "tables":
			query = fmt.Sprintf("SELECT TABLE_NAME as table_name, TABLE_TYPE as table_type FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME", ph(1))
			args = []any{p.config.Database}
		case "columns":
			tableName, _ := req.Params["table_name"].(string)
			query = fmt.Sprintf("SELECT COLUMN_NAME as column_name, DATA_TYPE as data_type, IS_NULLABLE as is_nullable, COLUMN_DEFAULT as column_default FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION", ph(1), ph(2))
			args = []any{p.config.Database, tableName}
		default:
			return nil, fmt.Errorf("unknown metadata_type: %s", metadataType)
		}
	case "mssql":
		switch metadataType {
		case "schemas":
			query = "SELECT name AS schema_name FROM sys.schemas ORDER BY name"
		case "tables":
			schemaFilter := "dbo"
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			query = fmt.Sprintf("SELECT t.name AS table_name, CASE WHEN t.type = 'U' THEN 'BASE TABLE' ELSE 'VIEW' END AS table_type FROM sys.tables t INNER JOIN sys.schemas s ON t.schema_id = s.schema_id WHERE s.name = %s ORDER BY t.name", ph(1))
			args = []any{schemaFilter}
		case "columns":
			tableName, _ := req.Params["table_name"].(string)
			schemaFilter := "dbo"
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			query = fmt.Sprintf("SELECT c.name AS column_name, TYPE_NAME(c.user_type_id) AS data_type, CASE c.is_nullable WHEN 1 THEN 'YES' ELSE 'NO' END AS is_nullable, dc.definition AS column_default FROM sys.columns c INNER JOIN sys.tables t ON c.object_id = t.object_id INNER JOIN sys.schemas s ON t.schema_id = s.schema_id LEFT JOIN sys.default_constraints dc ON c.default_object_id = dc.object_id WHERE s.name = %s AND t.name = %s ORDER BY c.column_id", ph(1), ph(2))
			args = []any{schemaFilter, tableName}
		default:
			return nil, fmt.Errorf("unknown metadata_type: %s", metadataType)
		}
	case "clickhouse":
		switch metadataType {
		case "schemas":
			query = "SELECT name AS schema_name FROM system.databases ORDER BY name"
		case "tables":
			dbFilter := p.config.Database
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				dbFilter = v
			}
			query = fmt.Sprintf("SELECT name AS table_name, engine AS table_type FROM system.tables WHERE database = %s ORDER BY name", ph(1))
			args = []any{dbFilter}
		case "columns":
			tableName, _ := req.Params["table_name"].(string)
			dbFilter := p.config.Database
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				dbFilter = v
			}
			query = fmt.Sprintf("SELECT name AS column_name, type AS data_type, '' AS is_nullable, default_expression AS column_default FROM system.columns WHERE database = %s AND table = %s ORDER BY position", ph(1), ph(2))
			args = []any{dbFilter, tableName}
		default:
			return nil, fmt.Errorf("unknown metadata_type: %s", metadataType)
		}
	case "oracle":
		switch metadataType {
		case "schemas":
			query = "SELECT username AS schema_name FROM all_users ORDER BY username"
		case "tables":
			schemaFilter := ""
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			if schemaFilter != "" {
				query = fmt.Sprintf("SELECT table_name, 'BASE TABLE' AS table_type FROM all_tables WHERE owner = %s ORDER BY table_name", ph(1))
				args = []any{schemaFilter}
			} else {
				query = "SELECT table_name, 'BASE TABLE' AS table_type FROM user_tables ORDER BY table_name"
			}
		case "columns":
			tableName, _ := req.Params["table_name"].(string)
			schemaFilter := ""
			if v, ok := req.Params["schema_filter"].(string); ok && v != "" {
				schemaFilter = v
			}
			if schemaFilter != "" {
				query = fmt.Sprintf("SELECT column_name, data_type, nullable AS is_nullable, data_default AS column_default FROM all_tab_columns WHERE owner = %s AND table_name = %s ORDER BY column_id", ph(1), ph(2))
				args = []any{schemaFilter, tableName}
			} else {
				query = fmt.Sprintf("SELECT column_name, data_type, nullable AS is_nullable, data_default AS column_default FROM user_tab_columns WHERE table_name = %s ORDER BY column_id", ph(1))
				args = []any{tableName}
			}
		default:
			return nil, fmt.Errorf("unknown metadata_type: %s", metadataType)
		}
	default:
		return nil, fmt.Errorf("unsupported db type for metadata: %s", p.dbType)
	}

	// Execute the metadata query using the same query handler
	params := map[string]any{
		"query":    query,
		"max_rows": float64(10000),
	}
	if len(args) > 0 {
		params["params"] = args
	}
	metaReq := &proxy.ActionRequest{
		Action: "db_query",
		Params: params,
	}
	return p.handleQuery(ctx, pool, metaReq)
}

// CollectMetadata returns version and connection info for the underlying database.
func (p *Proxy) CollectMetadata(ctx context.Context) (map[string]any, error) {
	p.mu.RLock()
	pool := p.pool
	cfg := p.config
	p.mu.RUnlock()

	if pool == nil {
		return nil, fmt.Errorf("not connected")
	}

	meta := map[string]any{
		"db_type":  p.dbType,
		"host":     cfg.Host,
		"port":     cfg.Port,
		"database": cfg.Database,
	}

	var versionQuery string
	switch p.dbType {
	case "postgresql":
		versionQuery = "SELECT version()"
	case "mysql":
		versionQuery = "SELECT VERSION()"
	case "mssql":
		versionQuery = "SELECT @@VERSION"
	case "clickhouse":
		versionQuery = "SELECT version()"
	case "oracle":
		versionQuery = "SELECT banner FROM v$version WHERE ROWNUM = 1"
	}

	if versionQuery != "" {
		var version string
		if err := pool.QueryRowContext(ctx, versionQuery).Scan(&version); err == nil {
			meta["version"] = version
		}
	}

	if p.dbType == "mssql" {
		var serverName string
		if err := pool.QueryRowContext(ctx, "SELECT @@SERVERNAME").Scan(&serverName); err == nil {
			meta["server_name"] = serverName
		}
	}

	return meta, nil
}
