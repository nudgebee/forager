package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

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
