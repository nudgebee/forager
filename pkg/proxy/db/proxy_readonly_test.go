package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"

	"nudgebee/forager/pkg/proxy"
)

func TestProxy_HandleQuery_ReadOnlyUnsupportedType(t *testing.T) {
	for _, dbType := range []string{"mssql", "oracle"} {
		t.Run(dbType, func(t *testing.T) {
			p := New(dbType, testLogger())
			// A nil pool: the refusal must come before anything is sent.
			_, err := p.handleQuery(context.Background(), nil, &proxy.ActionRequest{
				Action: "db_query",
				Params: map[string]any{"query": "SELECT 1", "read_only": true},
			})
			if err == nil || !strings.Contains(err.Error(), "read_only is not supported") {
				t.Fatalf("expected read_only refusal for %s, got %v", dbType, err)
			}
		})
	}
}

// TestProxy_HandleQuery_ReadOnly_Postgres needs a real server, because the
// point is that Postgres itself refuses the write. Set
// FORAGER_TEST_POSTGRES_DSN (e.g. "host=localhost port=5432 user=postgres
// dbname=postgres sslmode=disable") to run it.
func TestProxy_HandleQuery_ReadOnly_Postgres(t *testing.T) {
	dsn := os.Getenv("FORAGER_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("FORAGER_TEST_POSTGRES_DSN not set")
	}
	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	// One connection, so a read-only setting that outlived its query would be
	// visible to the next one.
	pool.SetMaxOpenConns(1)

	ctx := context.Background()
	table := fmt.Sprintf("forager_read_only_%d", time.Now().UnixNano())
	if _, err := pool.ExecContext(ctx, "CREATE TABLE "+table+" (id int)"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pool.ExecContext(ctx, "DROP TABLE IF EXISTS "+table) }()
	if _, err := pool.ExecContext(ctx, "INSERT INTO "+table+" VALUES (1)"); err != nil {
		t.Fatal(err)
	}

	p := New("postgresql", testLogger())
	// SELECT-shaped, so a prefix filter would pass it; only the server stops it.
	deleting := "WITH d AS (DELETE FROM " + table + " RETURNING id) SELECT count(*) FROM d"
	query := func(sqlText string, readOnly bool) (map[string]any, error) {
		params := map[string]any{"query": sqlText}
		if readOnly {
			params["read_only"] = true
		}
		resp, err := p.handleQuery(ctx, pool, &proxy.ActionRequest{Action: "db_query", Params: params})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(resp.Data), &out); err != nil {
			t.Fatal(err)
		}
		return out, nil
	}
	count := func() int {
		var n int
		if err := pool.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if _, err := query(deleting, true); err == nil || !strings.Contains(err.Error(), "read-only transaction") {
		t.Fatalf("expected the server to refuse the write, got %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("row was deleted under read_only: count=%d", n)
	}

	out, err := query("SELECT id FROM "+table, true)
	if err != nil {
		t.Fatal(err)
	}
	if out["read_only"] != true {
		t.Fatalf("expected read_only echoed in the response, got %v", out["read_only"])
	}

	// The same (only) connection still writes: nothing leaked past the query.
	if _, err := pool.ExecContext(ctx, "INSERT INTO "+table+" VALUES (2)"); err != nil {
		t.Fatalf("connection stayed read-only after the query: %v", err)
	}
	// With read_only in the agent's own config file the message need not ask,
	// and the refusal says where the rule comes from.
	p.localReadOnly = true
	if _, err := query(deleting, false); err == nil || !strings.Contains(err.Error(), "agent's own config file") {
		t.Fatalf("expected the local read_only to refuse the write, got %v", err)
	}
	p.localReadOnly = false

	// And without the flag the statement does delete — the refusal above was
	// the flag's doing, not the statement's.
	if _, err := query(deleting, false); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("expected rows deleted without read_only, count=%d", n)
	}
}

// TestProxy_HandleQuery_ReadOnly_MySQL needs a real MySQL or MariaDB: what they
// run in one query, and what ends a transaction, is the point. Set
// FORAGER_TEST_MYSQL_DSN (e.g. "root:pass@tcp(127.0.0.1:3306)/test") to run it.
func TestProxy_HandleQuery_ReadOnly_MySQL(t *testing.T) {
	dsn := os.Getenv("FORAGER_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("FORAGER_TEST_MYSQL_DSN not set")
	}
	pool, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	// One connection, so a read-only setting that outlived its query would be
	// visible to the next one.
	pool.SetMaxOpenConns(1)

	ctx := context.Background()
	table := fmt.Sprintf("forager_read_only_%d", time.Now().UnixNano())
	p := New("mysql", testLogger())
	query := func(sqlText string, readOnly bool) (string, error) {
		resp, err := p.handleQuery(ctx, pool, &proxy.ActionRequest{Params: map[string]any{"query": sqlText, "read_only": readOnly}})
		if err != nil {
			return "", err
		}
		return resp.Data, nil
	}
	for _, setup := range []string{
		"CREATE TABLE " + table + " (id int)", "INSERT INTO " + table + " VALUES (1)",
		"CREATE FUNCTION " + table + "_f() RETURNS INT DETERMINISTIC BEGIN DELETE FROM " + table + "; RETURN 1; END",
		"CREATE PROCEDURE " + table + "_p() BEGIN COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM " + table + "; END",
	} {
		if _, err := query(setup, false); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		_, _ = pool.ExecContext(ctx, "DROP FUNCTION IF EXISTS "+table+"_f")
		_, _ = pool.ExecContext(ctx, "DROP PROCEDURE IF EXISTS "+table+"_p")
		_, _ = pool.ExecContext(ctx, "DROP TABLE IF EXISTS "+table)
	}()

	block := "COMMIT; SET SESSION TRANSACTION READ WRITE; DELETE FROM " + table
	for _, change := range []string{
		"DELETE FROM " + table,
		"DROP TABLE " + table,
		"TRUNCATE TABLE " + table,
		"CREATE TABLE " + table + "_2 (id int)",
		"CALL " + table + "_p()",
		// MariaDB runs these outside a procedure too.
		"BEGIN NOT ATOMIC " + block + "; END",
		"/* a note */ IF 1 THEN " + block + "; END IF",
		"/*!50000 BEGIN NOT ATOMIC " + block + "; END */",
		"/*M! BEGIN NOT ATOMIC " + block + "; END */",
		"EXECUTE IMMEDIATE 'BEGIN NOT ATOMIC " + block + "; END'",
		"SELECT 1; " + block,
		"SELECT 1 /*! ; " + block + " */",
		"EXPLAIN BEGIN NOT ATOMIC " + block + "; END",
		"`select`: BEGIN NOT ATOMIC " + block + "; END",
	} {
		if _, err := query(change, true); err == nil {
			t.Errorf("%s: expected it to be refused", change)
		}
	}
	// This one starts like a read; the read-only transaction refuses the change.
	if _, err := query("SELECT "+table+"_f()", true); err == nil || !strings.Contains(err.Error(), "READ ONLY transaction") {
		t.Errorf("a SELECT of a function that writes: expected the server to refuse it, got %v", err)
	}
	data, err := query("SELECT id FROM "+table, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(data, `"rows":[[1]]`) || !strings.Contains(data, `"read_only":true`) {
		t.Fatalf("got %s", data)
	}
	if _, err := query("INSERT INTO "+table+" VALUES (2)", false); err != nil {
		t.Fatalf("the pool stayed read-only after the query: %v", err)
	}
}

// txRecorder is a database that answers every query with no rows and notes
// what happened on its connection.
type txRecorder struct{ log []string }

func (r *txRecorder) Connect(context.Context) (driver.Conn, error) { return r, nil }
func (r *txRecorder) Driver() driver.Driver                        { return nil }
func (r *txRecorder) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("unused") }
func (r *txRecorder) Begin() (driver.Tx, error)                    { return nil, errors.New("unused") }
func (r *txRecorder) Close() error                                 { return nil }
func (r *txRecorder) Commit() error                                { return nil }
func (r *txRecorder) Rollback() error                              { r.log = append(r.log, "rollback"); return nil }
func (r *txRecorder) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	r.log = append(r.log, fmt.Sprintf("begin read-only=%v", o.ReadOnly))
	return r, nil
}
func (r *txRecorder) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	r.log = append(r.log, "query")
	return noRows{}, nil
}

type noRows struct{}

func (noRows) Columns() []string         { return []string{"a"} }
func (noRows) Close() error              { return nil }
func (noRows) Next([]driver.Value) error { return io.EOF }

func TestProxy_HandleQuery_LocalReadOnly(t *testing.T) {
	const (
		plain = "query"
		inTx  = "begin read-only=true, query, rollback"
	)
	for _, tt := range []struct {
		name, dbType string
		config       map[string]any
		want         string
	}{
		{"postgresql, file says true", "postgresql", map[string]any{"local_read_only": true}, inTx},
		{"mysql, file says true", "mysql", map[string]any{"local_read_only": true}, inTx},
		{"postgresql, file says false", "postgresql", map[string]any{"local_read_only": false}, plain},
		{"postgresql, no line", "postgresql", map[string]any{}, plain},
		// Nudgebee has read_only on by default. If the pushed value applied to
		// db_query, updating the forager would stop approved changes.
		{"postgresql, pushed value only", "postgresql", map[string]any{"read_only": true}, plain},
		// No read-only transaction to use. Refusing would stop every read.
		{"mssql, file says true", "mssql", map[string]any{"local_read_only": true}, plain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := New(tt.dbType, testLogger())
			tt.config["host"], tt.config["port"] = "127.0.0.1", 1
			// Nothing listens there; the settings are read before it connects.
			if err := p.Configure(tt.config, nil); err == nil {
				t.Fatal("expected the connection to fail")
			}
			rec := &txRecorder{}
			pool := sql.OpenDB(rec)
			defer func() { _ = pool.Close() }()

			resp, err := p.handleQuery(context.Background(), pool, &proxy.ActionRequest{Params: map[string]any{"query": "SELECT 1"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(rec.log, ", "); got != tt.want {
				t.Errorf("the connection saw %q, want %q", got, tt.want)
			}
			if echoed := strings.Contains(resp.Data, `"read_only":true`); echoed != (tt.want != plain) {
				t.Errorf("read_only echoed = %v: %s", echoed, resp.Data)
			}
		})
	}
}

func TestProxy_HandleExecute_LocalReadOnly(t *testing.T) {
	p := New("mssql", testLogger())
	p.localReadOnly = true
	// A nil pool: the refusal must come before anything is sent.
	_, err := p.handleExecute(context.Background(), nil, &proxy.ActionRequest{Params: map[string]any{"statement": "DELETE FROM t"}})
	if err == nil || !strings.Contains(err.Error(), "agent's own config file") {
		t.Fatalf("expected a refusal that names the config file, got %v", err)
	}
}

func TestProxy_ExplainReadOnly(t *testing.T) {
	refusedPG := fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: "25006"})
	refusedMySQL := &mysql.MySQLError{Number: 1792}
	other := &pgconn.PgError{Code: "42601"}
	for _, tt := range []struct {
		name      string
		local     bool
		err       error
		explained bool
	}{
		{"postgresql refused a change", true, refusedPG, true},
		{"mysql refused a change", true, refusedMySQL, true},
		{"not a read on mysql", true, errNotAMySQLRead, true},
		{"clickhouse refused a change", true, &clickhouse.Exception{Code: 164}, true},
		{"not a read on clickhouse", true, errNotAClickHouseRead, true},
		{"another error", true, other, false},
		{"the message asked for read_only, not the file", false, refusedPG, false},
	} {
		p := &Proxy{localReadOnly: tt.local}
		got := p.explainReadOnly(tt.err)
		if explained := strings.Contains(got.Error(), "agent's own config file"); explained != tt.explained {
			t.Errorf("%s: got %q", tt.name, got)
		}
		if !errors.Is(got, tt.err) {
			t.Errorf("%s: the original error is lost", tt.name)
		}
	}
}

func TestProxy_HandleQuery_ReadOnly_MySQLFirstWord(t *testing.T) {
	for query, want := range map[string]bool{
		"SELECT 1":                     true,
		" (select 1) union (select 2)": true,
		"SELECT/**/1":                  true,
		"-- a note\n# more\n/* and */ WITH x AS (SELECT 1) SELECT * FROM x": true,
		"SHOW TABLES":                            true,
		"/* logs/* */ SELECT 1":                  true,
		"explain select 1":                       true,
		"TABLE t":                                true,
		"DROP TABLE t":                           false,
		"CALL p()":                               false,
		"SET SESSION TRANSACTION READ WRITE":     false,
		"BEGIN NOT ATOMIC COMMIT; END":           false,
		"/* a */ IF 1 THEN COMMIT; END IF":       false,
		"/*! SELECT 1 */":                        false,
		"/*M! SELECT 1 */":                       false,
		"/*!50000 */ SELECT 1":                   false,
		"/*/ SELECT 1":                           false,
		"SELECT$x: BEGIN NOT ATOMIC COMMIT; END": false,
		"SELECTé: BEGIN NOT ATOMIC COMMIT; END":  false,
		"SELECT_x: BEGIN NOT ATOMIC COMMIT; END": false,
		"-- SELECT 1":                            false,
		"`select` 1":                             false,
	} {
		rec := &txRecorder{}
		pool := sql.OpenDB(rec)
		_, err := New("mysql", testLogger()).handleQuery(context.Background(), pool, &proxy.ActionRequest{Params: map[string]any{"query": query, "read_only": true}})
		_ = pool.Close()
		if (err == nil) != want || (len(rec.log) > 0) != want {
			t.Errorf("%q: err %v, the connection saw %q; want it sent: %v", query, err, rec.log, want)
		}
	}
}
