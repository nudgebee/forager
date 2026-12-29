package db

import (
	"errors"
	"strings"
)

// mysqlReads holds the first words a read-only query on MySQL or MariaDB may
// have. The read-only transaction is not enough there: DROP TABLE and other
// statements commit it before they run, and a CALL, or a BEGIN NOT ATOMIC block
// on MariaDB, can commit it, make the session writable and change data. None of
// these words starts such a statement, and in a WITH ... DELETE the transaction
// still refuses the change.
var mysqlReads = map[string]bool{
	"SELECT": true, "WITH": true, "SHOW": true, "DESCRIBE": true, "DESC": true, "EXPLAIN": true,
	"TABLE": true, "VALUES": true,
}

var errNotAMySQLRead = errors.New("a read-only query on MySQL must start with SELECT, WITH, SHOW, DESCRIBE, DESC, EXPLAIN, TABLE or VALUES")

// firstWord returns the first word of query in upper case, after any comments and
// opening parentheses. It returns "" for a /*! or /*M! comment, because MySQL and
// MariaDB run what is inside. With nested, it also returns "" for a comment with
// another /* in it, because the server ends that one later.
func firstWord(query string, nested bool) string {
	for {
		query = strings.TrimLeft(query, " \t\r\n(")
		var end string
		switch {
		case strings.HasPrefix(query, "/*!"), strings.HasPrefix(query, "/*M!"):
			return ""
		case strings.HasPrefix(query, "/*"):
			query, end = query[2:], "*/"
		case strings.HasPrefix(query, "--"), strings.HasPrefix(query, "#"):
			end = "\n"
		default:
			i := strings.IndexFunc(query, func(r rune) bool {
				return r != '_' && r != '$' && r < 0x80 && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			})
			if i < 0 {
				i = len(query)
			}
			return strings.ToUpper(query[:i])
		}
		comment, rest, found := strings.Cut(query, end)
		// A comment that ends in a slash holds a /*/, which opens another one.
		if !found || nested && end == "*/" && (strings.Contains(comment, "/*") || strings.HasSuffix(comment, "/")) {
			return ""
		}
		query = rest
	}
}
