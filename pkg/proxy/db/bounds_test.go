package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	mssql "github.com/microsoft/go-mssqldb"

	"nudgebee/forager/pkg/proxy"
)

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
	params["query"] = "SELECT 1"
	return p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "db_query", Params: params})
}

func TestProxy_HandleQuery_ResultTooLarge(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	d := &fakeDB{columns: []string{"a"}, next: func(_ int, dest []driver.Value) error {
		dest[0] = big
		return nil // never ends
	}}
	_, err := query(t, d, map[string]any{"max_rows": float64(1 << 40)})
	if !errors.Is(err, proxy.ErrResultTooLarge) {
		t.Fatalf("want ErrResultTooLarge, got %v", err)
	}
	if limit := proxy.MaxResultBytes >> 20; d.served > limit {
		t.Fatalf("read %d MiB of rows before stopping, limit is %d", d.served, limit)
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
