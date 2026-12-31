package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// clickHouseReads holds the first words a read-only query on ClickHouse may have.
// The server's readonly setting is not enough: it refuses a list of changes, and
// BACKUP, which can copy a table to another host, is not on it. Which others are
// missing depends on the version.
var clickHouseReads = map[string]bool{
	"SELECT": true, "WITH": true, "SHOW": true, "DESCRIBE": true, "DESC": true, "EXPLAIN": true, "EXISTS": true,
}

var (
	insertWord   = regexp.MustCompile(`(?i)\binsert\b`)
	parallelWith = regexp.MustCompile(`(?is)\bparallel\b.*\bwith\b`)
)

var errNotAClickHouseRead = errors.New("a read-only query on ClickHouse must start with SELECT, WITH, SHOW, DESCRIBE, DESC, EXPLAIN or EXISTS, without PARALLEL WITH, and a WITH or EXPLAIN must not contain the word INSERT; a comment before it must not contain another /*")

// isClickHouseRead reports whether query can only be a read. Two kinds start like
// one and are not:
//   - SELECT 1 PARALLEL WITH BACKUP ...: the server answers with an error, but has
//     already run the second statement.
//   - WITH ... INSERT and EXPLAIN PIPELINE INSERT: a login with readonly = 2 may
//     write a file with them.
//
// The words are looked for in the whole text, so a read that has them in a string
// is refused too.
func isClickHouseRead(query string) bool {
	word := firstWord(query, true) // ClickHouse nests comments
	if parallelWith.MatchString(query) || (word == "WITH" || word == "EXPLAIN") && insertWord.MatchString(query) {
		return false
	}
	return clickHouseReads[word]
}

// clickHouseReadOnly returns a context that sends the query it is used for with
// readonly = 1. The driver accepts sql.TxOptions{ReadOnly: true} but does nothing
// with it. The setting goes with that one query, so the connection keeps nothing
// of it. It is 1 and not 2, as 2 still lets a query write a file or to a URL; the
// cost is that a read with a SETTINGS clause is refused.
//
// A login whose own profile has readonly on keeps its level: with 1 it is already
// there, and with 2 the server does not let the setting be sent.
func clickHouseReadOnly(ctx context.Context, conn *sql.Conn) (context.Context, error) {
	var level string
	if err := conn.QueryRowContext(ctx, "SELECT value FROM system.settings WHERE name = 'readonly'").Scan(&level); err != nil {
		return nil, fmt.Errorf("reading the login's readonly setting: %w", err)
	}
	if level == "0" {
		ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"readonly": 1}))
	}
	return ctx, nil
}
