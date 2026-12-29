package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"nudgebee/forager/pkg/proxy"
)

func TestIsClickHouseRead(t *testing.T) {
	for query, want := range map[string]bool{
		"SELECT 1":                                               true,
		"(select 1) union all (select 2)":                        true,
		"-- a note\n/* and */ with 1 as x select x":              true,
		"SHOW TABLES":                                            true,
		"DESCRIBE TABLE t":                                       true,
		"exists table t":                                         true,
		"EXPLAIN SELECT 1":                                       true,
		"SELECT * FROM log WHERE op = 'insert'":                  true,
		"BACKUP TABLE t TO File('t.zip')":                        false,
		"INSERT INTO t SELECT 1":                                 false,
		"GRANT r TO u":                                           false,
		"SET readonly = 0":                                       false,
		"WITH 1 AS x INSERT INTO t SELECT x":                     false,
		"WITH 1 AS x insert/**/into t SELECT x":                  false,
		"EXPLAIN INSERT INTO t SELECT 1":                         false,
		"SELECT parallel FROM jobs":                              true,
		"SELECT 1 PARALLEL WITH BACKUP TABLE t TO File('t.zip')": false,
		"SELECT 1 parallel/* a */\nwith BACKUP TABLE t TO File('t.zip')": false,
		"SHOW TABLES PARALLEL WITH BACKUP TABLE t TO File('t.zip')":      false,
		// ClickHouse nests comments, so each of these is a BACKUP for the server.
		"/* /* */ SELECT */ BACKUP TABLE t TO File('t.zip')":    false,
		"/* a /*/ SELECT */ */ BACKUP TABLE t TO File('t.zip')": false,
		"": false,
	} {
		if got := isClickHouseRead(query); got != want {
			t.Errorf("%q: got %v, want %v", query, got, want)
		}
	}
}

func TestProxy_HandleQuery_ReadOnly_ClickHouseNotSent(t *testing.T) {
	p := New("clickhouse", testLogger())
	run := func(pool *sql.DB, query string) error {
		_, err := p.handleQuery(context.Background(), pool, &proxy.ActionRequest{Params: map[string]any{"query": query, "read_only": true}})
		return err
	}
	// A nil pool: the refusal must come before anything is sent.
	if err := run(nil, "BACKUP TABLE t TO File('t.zip')"); !errors.Is(err, errNotAClickHouseRead) {
		t.Errorf("got %v, want the refusal", err)
	}

	// Without the login's level the query must not run.
	server := &fakeClickHouse{err: errors.New("no")}
	pool := sql.OpenDB(server)
	defer func() { _ = pool.Close() }()
	if err := run(pool, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "login's readonly setting") {
		t.Errorf("got %v, want the failed check", err)
	}
	if server.queries != 1 {
		t.Errorf("the server saw %d queries, want only the check", server.queries)
	}
}

// The level of the login decides if the setting is sent. The driver keeps the
// settings of a context to itself, so what shows is only whether there are any.
func TestClickHouseReadOnly_Level(t *testing.T) {
	for level, sent := range map[string]bool{"0": true, "1": false, "2": false} {
		pool := sql.OpenDB(&fakeClickHouse{level: level})
		conn, err := pool.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		got, err := clickHouseReadOnly(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		if (got != ctx) != sent {
			t.Errorf("readonly = %s: setting sent = %v, want %v", level, got != ctx, sent)
		}
		_ = conn.Close()
		_ = pool.Close()
	}
}

// TestProxy_HandleQuery_ReadOnly_ClickHouse needs a real server: what gets past its
// readonly setting is the point. Set FORAGER_TEST_CLICKHOUSE_DSN (e.g.
// "clickhouse://127.0.0.1:9000?username=default") to run it. The login must be
// allowed to create users and backups.
func TestProxy_HandleQuery_ReadOnly_ClickHouse(t *testing.T) {
	dsn := os.Getenv("FORAGER_TEST_CLICKHOUSE_DSN")
	if dsn == "" {
		t.Skip("FORAGER_TEST_CLICKHOUSE_DSN not set")
	}
	base, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	open := func(user string) *sql.DB {
		u, q := *base, base.Query()
		if user != "" {
			q.Set("username", user)
			q.Del("password")
		}
		u.RawQuery = q.Encode()
		pool, err := sql.Open("clickhouse", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.Close() })
		// One connection, so a setting that outlived its query would be visible
		// to the next one.
		pool.SetMaxOpenConns(1)
		return pool
	}
	admin := open("")
	exec := func(statement string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	p := New("clickhouse", testLogger())
	query := func(pool *sql.DB, sqlText string, readOnly bool) (string, error) {
		resp, err := p.handleQuery(ctx, pool, &proxy.ActionRequest{Params: map[string]any{"query": sqlText, "read_only": readOnly}})
		if err != nil {
			return "", err
		}
		return resp.Data, nil
	}

	table := fmt.Sprintf("forager_read_only_%d", time.Now().UnixNano())
	exec("CREATE TABLE " + table + " (id Int32) ENGINE = MergeTree ORDER BY id")
	defer func() { _, _ = admin.ExecContext(context.Background(), "DROP TABLE IF EXISTS "+table) }()
	exec("INSERT INTO " + table + " VALUES (1)")
	logins := map[string]*sql.DB{"readonly = 0": open("")}
	for _, level := range []string{"1", "2"} {
		user := table + "_ro" + level
		exec("CREATE USER " + user + " IDENTIFIED WITH no_password SETTINGS readonly = " + level)
		defer func() { _, _ = admin.ExecContext(context.Background(), "DROP USER IF EXISTS "+user) }()
		exec("GRANT CURRENT GRANTS ON *.* TO " + user)
		logins["readonly = "+level] = open(user)
	}

	// The server runs this one under every level, so the check in front is needed.
	conn, err := logins["readonly = 1"].Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backup := "BACKUP TABLE " + table + " TO File('" + table + "_%s.zip')"
	if rows, err := conn.QueryContext(ctx, fmt.Sprintf(backup, "direct")); err != nil {
		t.Errorf("the server refused a BACKUP under readonly = 1: %v", err)
	} else {
		_ = rows.Close()
	}
	_ = conn.Close()

	var refused *clickhouse.Exception
	for name, pool := range logins {
		for _, change := range []string{
			fmt.Sprintf(backup, "a"),
			"SELECT 1 PARALLEL WITH " + fmt.Sprintf(backup, "b"),
			"/* /* */ SELECT */ " + fmt.Sprintf(backup, "c"),
			"WITH 2 AS x INSERT INTO " + table + " SELECT x",
			"WITH 'a' AS x INSERT INTO FUNCTION file('" + table + ".csv', 'CSV', 'a String') SELECT x",
			"EXPLAIN PIPELINE INSERT INTO FUNCTION file('" + table + ".csv', 'CSV', 'a String') SELECT 'a'",
			"INSERT INTO " + table + " SELECT 2",
			"TRUNCATE TABLE " + table,
			"DROP TABLE " + table,
			"ALTER DATABASE default MODIFY COMMENT 'a'",
			"SET readonly = 0",
		} {
			if _, err := query(pool, change, true); !errors.Is(err, errNotAClickHouseRead) {
				t.Errorf("%s: %s: got %v, want it refused before it is sent", name, change, err)
			}
		}
		// These start like a read, so the server has to refuse them.
		for change, code := range map[string]int32{
			"SELECT 1 SETTINGS readonly = 0": 164,
			"SELECT 1; DROP TABLE " + table:  62,
		} {
			if _, err := query(pool, change, true); !errors.As(err, &refused) || refused.Code != code {
				t.Errorf("%s: %s: got %v, want the server's error %d", name, change, err, code)
			}
		}
		data, err := query(pool, "SELECT id FROM "+table, true)
		if err != nil {
			t.Errorf("%s: a read failed: %v", name, err)
		}
		if !strings.Contains(data, `"rows":[[1]]`) || !strings.Contains(data, `"read_only":true`) {
			t.Errorf("%s: got %s, want the one row, unchanged", name, data)
		}
	}
	// The setting itself: without it this login may read a file.
	if _, err := query(logins["readonly = 0"], "SELECT * FROM file('"+table+".csv', 'CSV', 'a String')", true); !errors.As(err, &refused) || refused.Code != 164 {
		t.Errorf("a login that can write: got %v, want readonly = 1 to refuse the file", err)
	}
	if data, err := query(admin, "SELECT count() FROM system.backups WHERE position(name, '"+table+"') > 0", false); err != nil || !strings.Contains(data, `"rows":[[1]]`) {
		t.Errorf("got %s, %v; want only the backup made directly", data, err)
	}

	// With read_only in the agent's own config file the message need not ask,
	// and the refusal says where the rule comes from.
	p.localReadOnly = true
	if _, err := query(admin, "TRUNCATE TABLE "+table, false); err == nil || !strings.Contains(err.Error(), "agent's own config file") {
		t.Errorf("expected the local read_only to refuse the write, got %v", err)
	}
	if _, err := query(admin, "SELECT 1", false); err != nil {
		t.Error(err)
	}
	p.localReadOnly = false

	// And nothing of the setting stayed on the only connection.
	exec("TRUNCATE TABLE " + table)
}
