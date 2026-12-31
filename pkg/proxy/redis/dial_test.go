package redis

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProxy_Configure_RefusesMetadataAddress(t *testing.T) {
	for _, tlsEnabled := range []bool{false, true} {
		err := New(testLogger()).Configure(map[string]any{
			"host": "169.254.169.254", "port": 80, "tls_enabled": tlsEnabled,
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing to connect to link-local address") {
			t.Errorf("tls_enabled=%v: want a refusal, got %v", tlsEnabled, err)
		}
	}
}

func TestProxy_Configure_TLS(t *testing.T) {
	for _, tlsEnabled := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		first := make(chan byte, 1)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err == nil {
					select {
					case first <- b[0]:
					default:
					}
				}
				_ = c.Close()
			}
		}()

		_ = New(testLogger()).Configure(map[string]any{
			"host": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "tls_enabled": tlsEnabled,
		}, map[string]string{"password": "p"})
		_ = l.Close()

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
