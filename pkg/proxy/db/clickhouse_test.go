package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"nudgebee/forager/pkg/proxy"
)

// fakeClickHouse answers every query with err, or with level as its only row, and
// counts the queries and the closed connections.
type fakeClickHouse struct {
	err             error
	level           string
	closed, queries int
}

func (d *fakeClickHouse) Connect(context.Context) (driver.Conn, error) { return fakeCHConn{d}, nil }
func (d *fakeClickHouse) Driver() driver.Driver                        { return nil }

type fakeCHConn struct{ d *fakeClickHouse }

func (c fakeCHConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c fakeCHConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }
func (c fakeCHConn) Close() error                        { c.d.closed++; return nil }
func (c fakeCHConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.d.queries++
	if c.d.level != "" {
		return &levelRow{level: c.d.level}, nil
	}
	return nil, c.d.err
}

type levelRow struct {
	level string
	read  bool
}

func (r *levelRow) Columns() []string { return []string{"value"} }
func (r *levelRow) Close() error      { return nil }
func (r *levelRow) Next(dest []driver.Value) error {
	if r.read {
		return io.EOF
	}
	r.read, dest[0] = true, r.level
	return nil
}

func TestProxy_HandleQuery_ClickHouseNoResult(t *testing.T) {
	req := &proxy.ActionRequest{Params: map[string]any{"query": "INSERT INTO t SELECT 1"}}

	ended := &fakeClickHouse{err: io.EOF}
	pool := sql.OpenDB(ended)
	defer func() { _ = pool.Close() }()
	resp, err := New("clickhouse", testLogger()).handleQuery(context.Background(), pool, req)
	if err != nil {
		t.Fatalf("a statement without a result failed: %v", err)
	}
	for _, part := range []string{`"columns":[]`, `"row_count":0`, `"rows":null`} {
		if !strings.Contains(resp.Data, part) {
			t.Errorf("got %s, want %s in it", resp.Data, part)
		}
	}
	if ended.closed != 1 {
		t.Errorf("closed %d connections, want 1: a SET must not reach the next caller", ended.closed)
	}

	broken := sql.OpenDB(&fakeClickHouse{err: fmt.Errorf("reading the first packet: %w", io.EOF)})
	defer func() { _ = broken.Close() }()
	if _, err := New("clickhouse", testLogger()).handleQuery(context.Background(), broken, req); !errors.Is(err, io.EOF) {
		t.Errorf("a broken connection gave err %v, want the EOF", err)
	}
}

// TestProxy_HandleQuery_ClickHouse needs a real server: how the driver reports a
// statement without a result is the point. Set FORAGER_TEST_CLICKHOUSE_DSN (e.g.
// "clickhouse://127.0.0.1:9000?username=default") to run it.
func TestProxy_HandleQuery_ClickHouse(t *testing.T) {
	dsn := os.Getenv("FORAGER_TEST_CLICKHOUSE_DSN")
	if dsn == "" {
		t.Skip("FORAGER_TEST_CLICKHOUSE_DSN not set")
	}
	pool, err := sql.Open("clickhouse", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	ctx := context.Background()
	p := New("clickhouse", testLogger())
	table := fmt.Sprintf("forager_once_%d", time.Now().UnixNano())
	query := func(sqlText string) string {
		t.Helper()
		resp, err := p.handleQuery(ctx, pool, &proxy.ActionRequest{Params: map[string]any{"query": sqlText}})
		if err != nil {
			t.Fatalf("%s: %v", sqlText, err)
		}
		return resp.Data
	}
	defer func() { _, _ = pool.ExecContext(ctx, "DROP TABLE IF EXISTS "+table) }()

	query("CREATE TABLE " + table + " (id Int32) ENGINE = MergeTree ORDER BY id")
	query("INSERT INTO " + table + " VALUES (1)")
	query("/* a note */ INSERT INTO " + table + " SELECT 2")
	query("WITH 3 AS x INSERT INTO " + table + " SELECT x")
	query("ALTER TABLE " + table + " ADD COLUMN b Int32")
	query("KILL QUERY WHERE 0")
	if data := query("SELECT id, count() FROM " + table + " GROUP BY id ORDER BY id"); !strings.Contains(data, `"rows":[[1,1],[2,1],[3,1]]`) {
		t.Errorf("each INSERT was sent once, got %s", data)
	}
	// The connection of a SET is not used again.
	query("SET readonly = 1")
	query("DROP TABLE " + table)
	if _, err := p.handleQuery(ctx, pool, &proxy.ActionRequest{Params: map[string]any{"query": "INSERT INTO " + table + " SELECT 1"}}); err == nil {
		t.Error("an INSERT into a table that is gone succeeded")
	}
}
