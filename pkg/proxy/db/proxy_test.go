package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	mssql "github.com/microsoft/go-mssqldb"

	"nudgebee/forager/pkg/proxy"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestProxy_Type(t *testing.T) {
	p := New("postgresql", testLogger())
	if p.Type() != "db-proxy" {
		t.Fatalf("expected db-proxy, got %s", p.Type())
	}
}

func TestProxy_BuildDSN_PostgreSQL(t *testing.T) {
	p := New("postgresql", testLogger())
	p.config = Config{Host: "db.internal", Port: 5432, Database: "mydb", SSLMode: "require"}
	p.creds = map[string]string{"username": "admin", "password": "secret"}

	dsn, driver, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if driver != "pgx" {
		t.Fatalf("expected pgx driver, got %s", driver)
	}
	expected := "host=db.internal port=5432 user='admin' password='secret' dbname='mydb' sslmode=require"
	if dsn != expected {
		t.Fatalf("expected DSN %q, got %q", expected, dsn)
	}
}

func TestProxy_BuildDSN_PostgreSQL_DefaultSSL(t *testing.T) {
	p := New("postgresql", testLogger())
	p.config = Config{Host: "localhost", Port: 5432, Database: "testdb"}
	p.creds = map[string]string{"username": "u", "password": "p"}

	dsn, _, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	// Default ssl_mode should be "disable"
	expected := "host=localhost port=5432 user='u' password='p' dbname='testdb' sslmode=disable"
	if dsn != expected {
		t.Fatalf("expected DSN %q, got %q", expected, dsn)
	}
}

func TestProxy_BuildDSN_PostgreSQL_SpecialCharacters(t *testing.T) {
	for _, v := range []string{"", "good pw* $x", `it's`, `back\slash`, `ends with \`, `\'`, "'quoted'", "x sslmode=require host=other", "a@b:c/d?e#f%41", "tab\tnewline\nend"} {
		t.Run(v, func(t *testing.T) {
			p := New("postgresql", testLogger())
			p.config = Config{Host: "db.internal", Port: 5432, Database: "db" + v}
			p.creds = map[string]string{"username": "user" + v, "password": v}

			dsn, _, err := p.buildDSN()
			if err != nil {
				t.Fatalf("buildDSN: %v", err)
			}
			cfg, err := pgx.ParseConfig(dsn)
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if cfg.Password != v || cfg.User != "user"+v || cfg.Database != "db"+v {
				t.Fatalf("got user %q, password %q, database %q", cfg.User, cfg.Password, cfg.Database)
			}
			if cfg.Host != "db.internal" || cfg.TLSConfig != nil {
				t.Fatalf("host or sslmode changed: host %q, TLS %v", cfg.Host, cfg.TLSConfig != nil)
			}
		})
	}
}

func TestProxy_BuildDSN_PostgreSQL_TrimsSurroundingWhitespace(t *testing.T) {
	p := New("postgresql", testLogger())
	p.config = Config{Host: "db.internal", Port: 5432, Database: "mydb"}
	p.creds = map[string]string{"username": "admin\n", "password": " good pw\r\n"}

	dsn, _, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.User != "admin" || cfg.Password != "good pw" {
		t.Fatalf("got user %q, password %q", cfg.User, cfg.Password)
	}
}

func TestProxy_BuildDSN_MySQL(t *testing.T) {
	p := New("mysql", testLogger())
	p.config = Config{Host: "mysql.internal", Port: 3306, Database: "analytics"}
	p.creds = map[string]string{"username": "root", "password": "pass"}

	dsn, driver, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if driver != "mysql" {
		t.Fatalf("expected mysql driver, got %s", driver)
	}
	expected := "root:pass@tcp(mysql.internal:3306)/analytics"
	if dsn != expected {
		t.Fatalf("expected DSN %q, got %q", expected, dsn)
	}
}

func TestProxy_BuildDSN_MySQL_TLS(t *testing.T) {
	p := New("mysql", testLogger())
	p.config = Config{Host: "mysql.internal", Port: 3306, Database: "db", TLSEnabled: true}
	p.creds = map[string]string{"username": "u", "password": "p"}

	dsn, _, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	expected := "u:p@tcp(mysql.internal:3306)/db?tls=true"
	if dsn != expected {
		t.Fatalf("expected DSN %q, got %q", expected, dsn)
	}
}

func TestProxy_BuildDSN_Address(t *testing.T) {
	for host, want := range map[string]string{
		"fd00::1": "[fd00::1]:5000", "[fd00::1]": "[fd00::1]:5000", "10.0.0.1": "10.0.0.1:5000", "db.internal": "db.internal:5000",
	} {
		for _, dbType := range []string{"mysql", "mssql", "clickhouse"} {
			p := New(dbType, testLogger())
			p.config = Config{Host: host, Port: 5000, Database: "d"}
			if dsn, _, err := p.buildDSN(); err != nil || !strings.Contains(dsn, want) {
				t.Errorf("%s: want %s in %s (%v)", dbType, want, dsn, err)
			}
		}
	}
}

func TestProxy_BuildDSN_UnsupportedType(t *testing.T) {
	p := New("mongodb", testLogger()) // mongodb is not a SQL db type
	p.config = Config{Host: "h", Port: 27017, Database: "d"}
	p.creds = map[string]string{"username": "u", "password": "p"}

	_, _, err := p.buildDSN()
	if err == nil {
		t.Fatal("expected error for unsupported db type")
	}
}

func TestProxy_BuildDSN_MSSQL(t *testing.T) {
	p := New("mssql", testLogger())
	p.config = Config{Host: "sql.internal", Port: 1433, Database: "mydb"}
	p.creds = map[string]string{"username": "sa", "password": "pass"}

	dsn, driver, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if driver != "sqlserver" {
		t.Fatalf("expected sqlserver driver, got %s", driver)
	}
	if dsn == "" {
		t.Fatal("expected non-empty DSN")
	}
}

func TestProxy_BuildDSN_ClickHouse(t *testing.T) {
	p := New("clickhouse", testLogger())
	p.config = Config{Host: "ch.internal", Port: 9000, Database: "default"}
	p.creds = map[string]string{"username": "default", "password": ""}

	dsn, driver, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if driver != "clickhouse" {
		t.Fatalf("expected clickhouse driver, got %s", driver)
	}
	if dsn == "" {
		t.Fatal("expected non-empty DSN")
	}
}

func TestProxy_BuildDSN_Oracle(t *testing.T) {
	p := New("oracle", testLogger())
	p.config = Config{Host: "oracle.internal", Port: 1521, Database: "ORCL"}
	p.configRaw = map[string]any{}
	p.creds = map[string]string{"username": "sys", "password": "pass"}

	dsn, drv, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if drv != oracleDriverName {
		t.Fatalf("expected %s driver, got %s", oracleDriverName, drv)
	}
	// DSN format varies by build tag (godror vs go-ora); just verify it's non-empty
	if dsn == "" {
		t.Fatal("expected non-empty DSN")
	}
}

func TestProxy_BuildDSN_Oracle_ServiceName(t *testing.T) {
	p := New("oracle", testLogger())
	p.config = Config{Host: "oracle.internal", Port: 1521, Database: "ORCL"}
	p.configRaw = map[string]any{"service_name": "MYSERVICE"}
	p.creds = map[string]string{"username": "sys", "password": "pass"}

	dsn, _, err := p.buildDSN()
	if err != nil {
		t.Fatalf("buildDSN: %v", err)
	}
	if !strings.Contains(dsn, "MYSERVICE") {
		t.Fatalf("expected DSN to contain MYSERVICE, got %q", dsn)
	}
}

func TestProxy_HandleRequest_NotConfigured(t *testing.T) {
	p := New("postgresql", testLogger())
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "db_query"})
	if err == nil {
		t.Fatal("expected error when pool is nil")
	}
}

func TestProxy_HandleRequest_UnknownAction(t *testing.T) {
	p := New("postgresql", testLogger())
	// Manually set a non-nil pool to pass the nil check (won't actually connect)
	// This tests action routing only
	p.pool = nil // Will fail at nil check
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "db_unknown"})
	if err == nil {
		t.Fatal("expected error for nil pool")
	}
}

func TestProxy_HandleExecute_ReadOnly(t *testing.T) {
	p := New("postgresql", testLogger())
	p.readOnly = true

	// Provide a fake pool pointer to bypass nil check
	// handleExecute checks readOnly before using pool
	// We need at least a non-nil pool to reach handleExecute
	// Actually, HandleRequest checks pool first, so let's test via handleExecute directly
	_, err := p.handleExecute(context.Background(), nil, &proxy.ActionRequest{
		Action: "db_execute",
		Params: map[string]any{"statement": "DELETE FROM users"},
	})
	if err == nil {
		t.Fatal("expected error for read-only execute")
	}
	if err.Error() != "datasource is read-only, execute not allowed" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProxy_HandleQuery_MissingQuery(t *testing.T) {
	p := New("postgresql", testLogger())
	_, err := p.handleQuery(context.Background(), nil, &proxy.ActionRequest{
		Action: "db_query",
		Params: map[string]any{},
	})
	if err == nil {
		t.Fatal("expected error for missing query")
	}
}

func TestProxy_HandleExecute_MissingStatement(t *testing.T) {
	p := New("postgresql", testLogger())
	p.readOnly = false
	_, err := p.handleExecute(context.Background(), nil, &proxy.ActionRequest{
		Action: "db_execute",
		Params: map[string]any{},
	})
	if err == nil {
		t.Fatal("expected error for missing statement")
	}
}

func TestProxy_HealthCheck_NotConfigured(t *testing.T) {
	p := New("postgresql", testLogger())
	err := p.HealthCheck(context.Background())
	if err == nil {
		t.Fatal("expected error when pool is nil")
	}
}

func TestProxy_Close_NoPool(t *testing.T) {
	p := New("postgresql", testLogger())
	if err := p.Close(); err != nil {
		t.Fatalf("Close with no pool: %v", err)
	}
}

func TestProxy_Configure_Defaults(t *testing.T) {
	// This will fail at PingContext (no real DB) but we can test config parsing
	p := New("postgresql", testLogger())
	err := p.Configure(map[string]any{
		"host":     "localhost",
		"port":     float64(5432), // JSON numbers are float64
		"database": "testdb",
	}, map[string]string{"username": "u", "password": "p"})

	// Will fail because no real PG is running, but config should be parsed
	if err == nil {
		t.Fatal("expected connection error (no real DB)")
	}

	// Verify defaults were applied
	if p.config.MaxOpen != 5 {
		t.Fatalf("expected MaxOpen=5, got %d", p.config.MaxOpen)
	}
	if p.config.MaxIdle != 2 {
		t.Fatalf("expected MaxIdle=2, got %d", p.config.MaxIdle)
	}
	if p.config.MaxLifetime != 300 {
		t.Fatalf("expected MaxLifetime=300, got %d", p.config.MaxLifetime)
	}
}

func TestProxy_HandleMetadata_UnknownType(t *testing.T) {
	p := New("postgresql", testLogger())
	_, err := p.handleMetadata(context.Background(), nil, &proxy.ActionRequest{
		Action: "db_metadata",
		Params: map[string]any{"metadata_type": "invalid"},
	})
	if err == nil {
		t.Fatal("expected error for unknown metadata_type")
	}
}

func TestSanitizeQuery(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "raw SQL passthrough",
			input: "SELECT pid, datname FROM pg_stat_activity WHERE state = 'active'",
			want:  "SELECT pid, datname FROM pg_stat_activity WHERE state = 'active'",
		},
		{
			name:  "psql copy wrapper double quotes",
			input: `psql -c "\copy (SELECT pid, datname FROM pg_stat_activity) TO stdout WITH CSV HEADER"`,
			want:  "SELECT pid, datname FROM pg_stat_activity",
		},
		{
			name:  "psql copy wrapper single quotes",
			input: `psql -c '\copy (SELECT * FROM users WHERE name = $$John$$) TO stdout WITH CSV HEADER'`,
			want:  `SELECT * FROM users WHERE name = $$John$$`,
		},
		{
			name:  "psql copy wrapper shell-escaped single quotes",
			input: `psql -c '\copy (SELECT tablename FROM pg_tables WHERE schemaname = '\''public'\'' AND tablename NOT LIKE '\''pg_%'\'') TO stdout WITH CSV HEADER'`,
			want:  `SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT LIKE 'pg_%'`,
		},
		{
			name:  "psql with dbname flag",
			input: `psql --dbname mydb -c "\copy (SELECT 1) TO stdout WITH CSV HEADER"`,
			want:  "SELECT 1",
		},
		{
			name:  "psql plain query",
			input: `psql -c "EXPLAIN ANALYZE SELECT * FROM orders"`,
			want:  "EXPLAIN ANALYZE SELECT * FROM orders",
		},
		{
			name:  "mariadb wrapper",
			input: `mariadb --user $MYSQL_USER --ssl=0 --password=$MYSQL_PASSWD --host $MYSQL_HOST --port $MYSQL_PORT --database $MYSQL_DATABASE -e "SELECT * FROM users"`,
			want:  "SELECT * FROM users",
		},
		{
			name:  "mysql wrapper",
			input: `mysql --user root -e "SHOW TABLES"`,
			want:  "SHOW TABLES",
		},
		{
			name:  "psql without -c flag passthrough",
			input: `psql mydb`,
			want:  `psql mydb`,
		},
		{
			name:  "empty string",
			input: "",
			want:  "",
		},
		{
			name:  "nested parens in copy",
			input: `psql -c "\copy (SELECT count(*) FROM (SELECT 1) sub) TO stdout WITH CSV HEADER"`,
			want:  "SELECT count(*) FROM (SELECT 1) sub",
		},
		{
			name:  "psql with flags after -c",
			input: `psql -c "SELECT 1" --dbname mydb`,
			want:  "SELECT 1",
		},
		{
			name:  "mariadb with flags after -e",
			input: `mariadb -e "SELECT 1" --database mydb`,
			want:  "SELECT 1",
		},
		{
			name:  "sqlcmd wrapper",
			input: `sqlcmd -Q "SELECT name FROM sys.tables" -s "	" -W`,
			want:  "SELECT name FROM sys.tables",
		},
		{
			name:  "sqlcmd with database flag",
			input: `sqlcmd -d "mydb" -Q "SELECT @@VERSION" -s "	" -W`,
			want:  "SELECT @@VERSION",
		},
		{
			name:  "sqlcmd without -Q flag passthrough",
			input: `sqlcmd -S localhost`,
			want:  `sqlcmd -S localhost`,
		},
		{
			name:  "echo pipe to sqlplus double quotes",
			input: `echo "SELECT * FROM dual" | sqlplus -s user/pass@//host:1521/ORCL`,
			want:  "SELECT * FROM dual",
		},
		{
			name:  "echo pipe to sqlplus single quotes",
			input: `echo 'SELECT name FROM v$session' | sqlplus -s /nolog`,
			want:  "SELECT name FROM v$session",
		},
		{
			name:  "sqlplus here-string double quotes",
			input: `sqlplus -s user/pass@host <<< "SELECT sysdate FROM dual"`,
			want:  "SELECT sysdate FROM dual",
		},
		{
			name:  "sqlplus here-string single quotes",
			input: `sqlplus -s /nolog <<< 'SELECT 1 FROM dual'`,
			want:  "SELECT 1 FROM dual",
		},
		{
			name:  "sqlplus without here-string or pipe passthrough",
			input: `sqlplus -s user/pass@host @script.sql`,
			want:  `sqlplus -s user/pass@host @script.sql`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitizeQuery(tt.input)
			if got != tt.want {
				t.Errorf("sanitizeQuery(%q)\n  got:  %q\n  want: %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestProxy_HandleMetadata_UnsupportedDB(t *testing.T) {
	p := New("mongodb", testLogger()) // mongodb is not a SQL db type
	_, err := p.handleMetadata(context.Background(), nil, &proxy.ActionRequest{
		Action: "db_metadata",
		Params: map[string]any{"metadata_type": "schemas"},
	})
	if err == nil {
		t.Fatal("expected error for unsupported db type")
	}
}

var allTypes = []string{"postgresql", "mysql", "mssql", "clickhouse", "oracle"}

func configure(dbType, host string, port int, tlsEnabled bool) error {
	p := New(dbType, testLogger())
	defer func() { _ = p.Close() }()
	return p.Configure(map[string]any{
		"host": host, "port": port, "database": "d", "tls_enabled": tlsEnabled,
	}, map[string]string{"username": "u", "password": "p"})
}

func TestProxy_Configure_RefusesMetadataAddress(t *testing.T) {
	resolveEverythingTo(t, net.IPv4(169, 254, 169, 254))
	for _, dbType := range allTypes {
		for _, host := range []string{"169.254.169.254", "db.example.test"} {
			t.Run(dbType+"/"+host, func(t *testing.T) {
				err := configure(dbType, host, 80, false)
				if err == nil || !strings.Contains(err.Error(), "refusing to connect to link-local address") {
					t.Fatalf("want a refusal, got %v", err)
				}
			})
		}
	}
}

func TestProxy_Configure_DialsOrdinaryHost(t *testing.T) {
	for _, dbType := range allTypes {
		t.Run(dbType, func(t *testing.T) {
			port, dialled := listen(t, func(net.Conn) {})
			err := configure(dbType, "127.0.0.1", port, false)
			select {
			case <-dialled:
			default:
				t.Fatalf("the host was never dialled: %v", err)
			}
		})
	}
}

func TestProxy_Configure_ClickHouseTLS(t *testing.T) {
	for _, tlsEnabled := range []bool{false, true} {
		first := make(chan byte, 10)
		port, _ := listen(t, func(c net.Conn) {
			b := make([]byte, 1)
			if _, err := io.ReadFull(c, b); err == nil {
				select {
				case first <- b[0]:
				default:
				}
			}
		})
		_ = configure("clickhouse", "127.0.0.1", port, tlsEnabled)
		select {
		case b := <-first:
			if isTLS := b == 0x16; isTLS != tlsEnabled { // 0x16 opens a TLS handshake
				t.Errorf("tls_enabled=%v: first byte %#x", tlsEnabled, b)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("tls_enabled=%v: nothing was sent", tlsEnabled)
		}
	}
}

func TestCheckOracleHost(t *testing.T) {
	for host, refuse := range map[string]bool{
		"127.0.0.1":                      false,
		"tcps://127.0.0.1":               false,
		"127.0.0.1,127.0.0.2":            false,
		"[::1]":                          false,
		"tcps://169.254.169.254":         true,
		"127.0.0.1,169.254.169.254":      true,
		"127.0.0.1:1521;168.63.129.16":   true,
		"metadata.google.internal":       true,
		"(ADDRESS=(HOST=169.254.169.2))": true,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := checkOracleHost(ctx, host); (err != nil) != refuse {
			t.Errorf("%s: refused=%v, want %v (%v)", host, err != nil, refuse, err)
		}
		cancel()
	}
}

// listen accepts connections, runs handle on each, then closes it.
func listen(t *testing.T, handle func(net.Conn)) (int, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	dialled := make(chan struct{}, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case dialled <- struct{}{}:
			default:
			}
			go func() {
				_ = c.SetDeadline(time.Now().Add(time.Minute)) // 64 MiB takes a while with -race
				handle(c)
				_ = c.Close()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, dialled
}

// resolveEverythingTo makes every name resolve to ip for the test's duration.
func resolveEverythingTo(t *testing.T, ip net.IP) {
	t.Helper()
	prev := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = prev })
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go answerDNS(server, ip.To4())
			return client, nil
		},
	}
}

// answerDNS answers one DNS-over-TCP query: an A record for A, nothing for others.
func answerDNS(c net.Conn, ip net.IP) {
	defer func() { _ = c.Close() }()
	size := make([]byte, 2)
	if _, err := io.ReadFull(c, size); err != nil {
		return
	}
	q := make([]byte, binary.BigEndian.Uint16(size))
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}
	end := 12
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	question := q[12 : end+5]
	answers := byte(0)
	var record []byte
	if question[len(question)-3] == 1 {
		answers = 1
		record = append([]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}, ip...)
	}
	reply := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0}, question...)
	reply = append(reply, record...)
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
}

// fakeDB answers every query with the rows next produces.
type fakeDB struct {
	columns []string
	next    func(n int, dest []driver.Value) error
	served  int
	// cancelled says whether the query had been cancelled when its rows were closed.
	cancelled bool
}

func (d *fakeDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *fakeDB) Driver() driver.Driver                        { return nil }
func (d *fakeDB) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("unused") }
func (d *fakeDB) Begin() (driver.Tx, error)                    { return nil, errors.New("unused") }
func (d *fakeDB) Close() error                                 { return nil }
func (d *fakeDB) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeTx{}, nil
}
func (d *fakeDB) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &fakeRows{d, ctx}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeRows struct {
	d   *fakeDB
	ctx context.Context
}

func (r *fakeRows) Columns() []string { return r.d.columns }
func (r *fakeRows) Close() error {
	r.d.cancelled = r.ctx.Err() != nil
	return nil
}
func (r *fakeRows) Next(dest []driver.Value) error {
	err := r.d.next(r.d.served, dest)
	r.d.served++
	return err
}

func query(t *testing.T, d *fakeDB, params map[string]any) (*proxy.ActionResponse, error) {
	t.Helper()
	p := New("postgresql", testLogger())
	p.pool = sql.OpenDB(d)
	t.Cleanup(func() { _ = p.Close() })
	if params["query"] == nil {
		params["query"] = "SELECT 1"
	}
	return p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "db_query", Params: params})
}

// A write is cancelled here too, and its error says that it may have been saved.
func TestProxy_HandleQuery_ResultTooLarge(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	for _, readOnly := range []bool{true, false} {
		d := &fakeDB{columns: []string{"a"}, next: func(_ int, dest []driver.Value) error {
			dest[0] = big
			return nil // never ends
		}}
		statement := "SELECT 1"
		if !readOnly {
			statement = "INSERT INTO t SELECT 1 RETURNING a"
		}
		_, err := query(t, d, map[string]any{"query": statement, "max_rows": float64(1 << 40), "read_only": readOnly})
		if !errors.Is(err, proxy.ErrResultTooLarge) || errors.Is(err, errCutOff) == readOnly {
			t.Fatalf("read_only=%v: got %v", readOnly, err)
		}
		if limit := proxy.MaxResultBytes >> 20; d.served > limit {
			t.Fatalf("read_only=%v: read %d MiB of rows before stopping, limit is %d", readOnly, d.served, limit)
		}
		if !d.cancelled {
			t.Errorf("read_only=%v: not cancelled", readOnly)
		}
	}
}

// A row that says it is 1 GB is refused before there is room made for it.
func TestOpenPool_PostgresRowTooLarge(t *testing.T) {
	port, _ := listen(t, func(c net.Conn) {
		server := pgproto3.NewBackend(c, c)
		if _, err := server.ReceiveStartupMessage(); err != nil {
			return
		}
		server.Send(&pgproto3.AuthenticationOk{})
		server.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if server.Flush() != nil {
			return
		}
		if _, err := server.Receive(); err != nil {
			return
		}
		_, _ = c.Write([]byte{'D', 0x40, 0, 0, 0})
		_, _ = io.Copy(io.Discard, c)
	})
	err := New("postgresql", testLogger()).Configure(map[string]any{"host": "127.0.0.1", "port": port}, map[string]string{"username": "u"})
	if !isTooLarge(err) {
		t.Fatalf("want the row refused for its size, got %v", err)
	}
}

// fakeMySQL answers SELECT 1, which the proxy connects with, and then every other
// statement with reply, which writes packets with send until it is refused.
func fakeMySQL(t *testing.T, reply func(send func(...byte) bool)) *Proxy {
	t.Helper()
	port, _ := listen(t, func(c net.Conn) {
		seq := byte(0)
		send := func(payload ...byte) bool {
			for { // a payload of 16 MiB or more takes several packets
				n := min(len(payload), 1<<24-1)
				header := binary.LittleEndian.AppendUint32(nil, uint32(n))
				header[3] = seq
				seq++
				if _, err := c.Write(append(header, payload[:n]...)); err != nil {
					return false
				}
				payload = payload[n:]
				if n < 1<<24-1 {
					return true
				}
			}
		}
		receive := func() []byte {
			header := make([]byte, 4)
			if _, err := io.ReadFull(c, header); err != nil {
				return nil
			}
			seq = header[3] + 1
			header[3] = 0
			payload := make([]byte, binary.LittleEndian.Uint32(header))
			if _, err := io.ReadFull(c, payload); err != nil {
				return nil
			}
			return payload
		}
		greeting := append([]byte{10}, "8.0.0\x00\x01\x00\x00\x0012345678\x00"...)
		greeting = append(greeting, 0x08, 0xa2, 0x21, 0x02, 0x00, 0x08, 0x00, 21) // protocol 4.1, TLS off
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "123456789012\x00mysql_native_password\x00"...)
		if !send(greeting...) || receive() == nil || !send(0, 0, 0, 2, 0, 0, 0) {
			return
		}
		for {
			command := receive()
			if command == nil || command[0] != 3 {
				return
			}
			if string(command[1:]) == "SELECT 1" {
				mysqlColumn(send)
				send(1, '1')
				mysqlEOF(send, 0)
				continue
			}
			reply(send)
		}
	})
	p := New("mysql", testLogger())
	t.Cleanup(func() { _ = p.Close() })
	if err := p.Configure(map[string]any{"host": "127.0.0.1", "port": port}, map[string]string{"username": "u", "password": "p"}); err != nil {
		t.Fatal(err)
	}
	return p
}

func mysqlEOF(send func(...byte) bool, status byte) { send(0xfe, 0, 0, 2|status, 0) }

// mysqlColumn starts a result with one text column.
func mysqlColumn(send func(...byte) bool) {
	send(1)
	send(3, 'd', 'e', 'f', 0, 0, 0, 1, 'a', 0, 12, 0x21, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)
	mysqlEOF(send, 0)
}

func mysqlRow(size int) []byte {
	if size < 1<<24 {
		return append([]byte{0xfd, byte(size), byte(size >> 8), byte(size >> 16)}, make([]byte, size)...)
	}
	return append(binary.LittleEndian.AppendUint64([]byte{0xfe}, uint64(size)), make([]byte, size)...)
}

func run(p *Proxy, action, statement string, maxRows int) (*proxy.ActionResponse, error) {
	return p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: action, Params: map[string]any{
		"query": statement, "statement": statement, "max_rows": float64(maxRows),
	}})
}

// The driver holds a whole row, and one value can be 4 GB.
func TestProxy_HandleQuery_MySQLRowTooLarge(t *testing.T) {
	row := mysqlRow(200 << 20)
	p := fakeMySQL(t, func(send func(...byte) bool) {
		mysqlColumn(send)
		send(row...)
	})
	if _, err := run(p, "db_query", "SELECT big", 10); !errors.Is(err, proxy.ErrResultTooLarge) || errors.Is(err, errCutOff) {
		t.Fatalf("want ErrResultTooLarge, got %v", err)
	}
	if _, err := run(p, "db_query", "SELECT 1", 10); err != nil {
		t.Fatalf("the next query failed: %v", err)
	}
}

// At max_rows the rest of the rows are read and thrown away. A read that is stopped
// there still has its rows. A CALL may have been stopped halfway.
func TestProxy_HandleQuery_MySQLCutOffAfterMaxRows(t *testing.T) {
	row := mysqlRow(1 << 20)
	p := fakeMySQL(t, func(send func(...byte) bool) {
		mysqlColumn(send)
		for range 200 {
			if !send(row...) {
				return
			}
		}
		mysqlEOF(send, 0)
	})
	resp, err := run(p, "db_query", "SELECT many", 2)
	if err != nil || !strings.Contains(resp.Data, `"row_count":2`) {
		t.Fatalf("want the first 2 rows, got %v", err)
	}
	if _, err := run(p, "db_query", "CALL many()", 2); !errors.Is(err, errCutOff) {
		t.Fatalf("CALL: want errCutOff, got %v", err)
	}
	// Stopped on the way to max_rows, at the size of the result.
	if _, err := run(p, "db_query", "SELECT many", 200); !errors.Is(err, proxy.ErrResultTooLarge) || errors.Is(err, errCutOff) {
		t.Fatalf("SELECT over the limit: want ErrResultTooLarge, got %v", err)
	}
	if _, err := run(p, "db_query", "CALL many()", 200); !errors.Is(err, errCutOff) {
		t.Fatalf("CALL over the limit: want errCutOff, got %v", err)
	}
	if _, err := run(p, "db_execute", "CALL many()", 0); !errors.Is(err, errCutOff) {
		t.Fatalf("db_execute: want errCutOff, got %v", err)
	}
}

// A server whose first reply never ends.
func TestOpenPool_SQLServerReplyTooLarge(t *testing.T) {
	var sent atomic.Int64
	port, _ := listen(t, func(c net.Conn) {
		packet := make([]byte, 4096)
		packet[0], packet[2] = 4, 0x10 // a reply of 4096 bytes, not the last packet
		for {
			n, err := c.Write(packet)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	p := New("mssql", testLogger())
	err := p.Configure(map[string]any{"host": "127.0.0.1", "port": port}, map[string]string{"username": "u"})
	if !p.readLimitHit(err, 0) {
		t.Fatalf("want the reply refused for its size, got %v", err)
	}
	if got := sent.Load(); got > maxReplyRead+32<<20 { // and what the sockets hold
		t.Fatalf("took %d MiB", got>>20)
	}
}

// A query that fails on its own while another one is over the limit keeps its error.
func TestProxy_ReadLimitHit(t *testing.T) {
	p := New("mssql", testLogger())
	p.limitHits.Add(1)
	for _, tc := range []struct {
		err  error
		hits int64
		want bool
	}{
		{errors.New("Invalid TDS stream"), 0, true},
		{errors.New("Invalid TDS stream"), 1, false},
		{mssql.Error{Number: 208}, 0, false},
		{proxy.ErrResultTooLarge, 1, true},
		{nil, 0, false},
	} {
		if got := p.readLimitHit(tc.err, tc.hits); got != tc.want {
			t.Errorf("%v after %d: got %v", tc.err, tc.hits, got)
		}
	}
}

func TestProxy_HandleQuery_Reply(t *testing.T) {
	d := &fakeDB{columns: []string{"id", "name"}, next: func(n int, dest []driver.Value) error {
		if n == 3 {
			return io.EOF
		}
		dest[0], dest[1] = int64(n), []byte(`a "<b>"`)
		if n == 1 {
			dest[1] = nil
		}
		return nil
	}}
	resp, err := query(t, d, map[string]any{"max_rows": float64(2)})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"columns":[{"name":"id","nullable":false,"type":""},{"name":"name","nullable":false,"type":""}],` +
		`"rows":[[0,"a \"\u003cb\u003e\""],[1,null]],"row_count":2,"duration_ms":`
	if !strings.HasPrefix(resp.Data, want) || !strings.HasSuffix(resp.Data, "}") {
		t.Fatalf("got  %s\nwant %s…", resp.Data, want)
	}
}

// Closing the rows of a live query reads the rest of them, so a read is cancelled
// at max_rows. A write is not: that could undo it after it was reported as done.
func TestProxy_HandleQuery_MaxRowsCancelsOnlyReads(t *testing.T) {
	for _, readOnly := range []bool{true, false} {
		d := &fakeDB{columns: []string{"a"}, next: func(n int, dest []driver.Value) error {
			dest[0] = int64(n)
			return nil
		}}
		resp, err := query(t, d, map[string]any{"max_rows": float64(2), "read_only": readOnly})
		if err != nil {
			t.Fatalf("read_only=%v: %v", readOnly, err)
		}
		if !strings.Contains(resp.Data, `"rows":[[0],[1]],"row_count":2`) {
			t.Errorf("read_only=%v: got %s", readOnly, resp.Data)
		}
		if d.cancelled != readOnly {
			t.Errorf("read_only=%v: cancelled=%v", readOnly, d.cancelled)
		}
	}
}

func TestProxy_HandleQuery_UnencodableValue(t *testing.T) {
	d := &fakeDB{columns: []string{"a"}, next: func(_ int, dest []driver.Value) error {
		dest[0] = math.NaN()
		return nil
	}}
	if _, err := query(t, d, map[string]any{}); err == nil || !strings.Contains(err.Error(), "encoding row 1") {
		t.Fatalf("want an encoding error, got %v", err)
	}
}

func TestProxy_HandleRequest_DriverPanic(t *testing.T) {
	d := &fakeDB{columns: []string{"a"}, next: func(int, []driver.Value) error { panic("bad reply") }}
	if _, err := query(t, d, map[string]any{}); err == nil || !strings.Contains(err.Error(), "bad reply") {
		t.Fatalf("want the panic as an error, got %v", err)
	}
}

// A server that accepts the connection and then says nothing.
func TestProxy_ConfigureContext_ReturnsWhenContextEnds(t *testing.T) {
	for _, dbType := range allTypes {
		t.Run(dbType, func(t *testing.T) {
			t.Parallel()
			port, _ := listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			p := New(dbType, testLogger())
			start := time.Now()
			err := p.ConfigureContext(ctx, map[string]any{"host": "127.0.0.1", "port": port, "database": "d"},
				map[string]string{"username": "u", "password": "p"})
			if err == nil {
				t.Fatal("want an error")
			}
			if dbType == "postgresql" && !strings.Contains(err.Error(), "127.0.0.1") {
				t.Errorf("the driver's own error is lost: %v", err)
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Fatalf("returned after %v", took)
			}
		})
	}
}

// Close must not wait for a connection attempt, nor leave its pool open.
func TestProxy_CloseDuringConfigure(t *testing.T) {
	port, dialled := listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	p := New("postgresql", testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- p.ConfigureContext(ctx, map[string]any{"host": "127.0.0.1", "port": port}, nil)
	}()
	<-dialled
	closed := make(chan struct{})
	go func() { _ = p.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited for the connection attempt")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("want an error")
	}
	if err := p.Configure(map[string]any{"host": "127.0.0.1", "port": port}, nil); !errors.Is(err, errClosed) {
		t.Fatalf("want errClosed, got %v", err)
	}
}
