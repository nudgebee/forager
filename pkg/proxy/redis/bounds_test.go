package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"nudgebee/forager/pkg/proxy"
)

// fakeRedis answers "GET n" with a value of n MiB, refuses HELLO as
// Redis 5 does, and answers anything else with OK.
func fakeRedis(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	line := func() string {
		s, _ := r.ReadString('\n')
		return strings.TrimSpace(s)
	}
	for {
		n, err := strconv.Atoi(strings.TrimPrefix(line(), "*"))
		if err != nil {
			return
		}
		args := make([]string, n)
		for i := range args {
			line()
			args[i] = line()
		}
		if strings.EqualFold(args[0], "get") {
			mib, binary := strings.CutSuffix(args[1], "binary")
			fill := "x"
			if binary {
				fill = "\x00"
			}
			n, _ := strconv.Atoi(mib)
			_, _ = fmt.Fprintf(c, "$%d\r\n%s\r\n", n<<20, strings.Repeat(fill, n<<20))
			continue
		}
		if strings.EqualFold(args[0], "hello") {
			_, _ = io.WriteString(c, "-ERR unknown command 'HELLO'\r\n")
			continue
		}
		_, _ = io.WriteString(c, "+OK\r\n")
	}
}

func TestProxy_Command_ReplyTooLarge(t *testing.T) {
	p := New(testLogger())
	if err := p.Configure(map[string]any{"host": "127.0.0.1", "port": fakeRedis(t)}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })

	// Twice 20 MiB: the limit is for each reply, not for the connection. A zero byte
	// is six bytes of JSON.
	for i, c := range []struct {
		mib      string
		tooLarge bool
	}{{"20", false}, {"20", false}, {"40", true}, {"1", false}, {"8binary", true}, {"4binary", false}} {
		_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{
			Action: "redis_command", Params: map[string]any{"command": "GET", "args": []any{c.mib}},
		})
		if errors.Is(err, proxy.ErrResultTooLarge) != c.tooLarge || (err != nil) != c.tooLarge {
			t.Errorf("%d: GET %s MiB: %v", i, c.mib, err)
		}
	}
}

// A server that accepts the connection and then says nothing.
func TestProxy_ConfigureContext_ReturnsWhenContextEnds(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	for _, tlsEnabled := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		start := time.Now()
		err := New(testLogger()).ConfigureContext(ctx, map[string]any{
			"host": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "tls_enabled": tlsEnabled,
		}, nil)
		cancel()
		if err == nil {
			t.Errorf("tls_enabled=%v: want an error", tlsEnabled)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("tls_enabled=%v: returned after %v", tlsEnabled, took)
		}
	}
}
