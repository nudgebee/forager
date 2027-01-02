package db

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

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
