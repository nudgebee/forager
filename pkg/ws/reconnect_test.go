package ws

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestReconnectWaitBounds(t *testing.T) {
	const base, limit = 3 * time.Second, 30 * time.Second
	highest := func(n int64) int64 { return n - 1 }
	for attempt, want := range []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second, 24 * time.Second, 30 * time.Second, 30 * time.Second} {
		if got := reconnectWait(base, limit, attempt, highest); got != want {
			t.Errorf("attempt %d: longest wait = %v, want %v", attempt, got, want)
		}
		if got := reconnectWait(base, limit, attempt, func(int64) int64 { return 0 }); got != 0 {
			t.Errorf("attempt %d: shortest wait = %v, want 0", attempt, got)
		}
	}
	// Doubling must not overflow however many attempts have failed.
	if got := reconnectWait(base, limit, 1000, highest); got != limit {
		t.Errorf("attempt 1000: longest wait = %v, want %v", got, limit)
	}
	// A huge limit must not overflow the doubling or randN's bound.
	if got := reconnectWait(time.Hour, math.MaxInt64, 1000, highest); got != math.MaxInt64-1 {
		t.Errorf("max limit: longest wait = %v, want %v", got, time.Duration(math.MaxInt64-1))
	}
	if got := reconnectWait(0, limit, 0, highest); got != 0 {
		t.Errorf("zero base: wait = %v, want 0", got)
	}
}

// TestReconnectWaitSpreadsAgents pins the point of the jitter: agents that
// lose the relay at the same moment do not all redial it at the same moment.
func TestReconnectWaitSpreadsAgents(t *testing.T) {
	const agents = 200
	buckets := map[time.Duration]int{}
	for range agents {
		buckets[reconnectWait(3*time.Second, 30*time.Second, 0, rand.Int64N).Truncate(500*time.Millisecond)]++
	}
	for b, n := range buckets {
		if n > agents/2 {
			t.Fatalf("%d of %d agents redial within the same 500ms (%v); want them spread over the first 3s", n, agents, b)
		}
	}
	if len(buckets) < 5 {
		t.Fatalf("redials fell in %d half-second buckets, want spread over ~6", len(buckets))
	}
}

func TestBackoffSlowsDownWhileLoginIsRefused(t *testing.T) {
	highest := func(n int64) int64 { return n - 1 }
	dropped := errors.New("connection reset")
	var b backoff
	for i, step := range []struct {
		err  error
		held bool
		want time.Duration
	}{
		{errLoginRefused, false, 3 * time.Second},
		{errLoginRefused, false, 6 * time.Second},
		{errLoginRefused, false, 12 * time.Second},
		{errLoginRefused, false, 24 * time.Second},
		{errLoginRefused, false, 48 * time.Second},
		{errLoginRefused, false, 96 * time.Second},
		{errLoginRefused, false, 192 * time.Second},
		{errLoginRefused, false, 5 * time.Minute},
		{errLoginRefused, false, 5 * time.Minute},
		// Any other failure goes back to the quick retry, capped at 10s.
		{dropped, false, 3 * time.Second},
		{dropped, false, 6 * time.Second},
		{dropped, false, 10 * time.Second},
		{dropped, false, 10 * time.Second},
		// One refusal after a long outage must not jump to the 5-minute wait.
		{errLoginRefused, false, 3 * time.Second},
		{dropped, true, 3 * time.Second},
	} {
		if got := b.next(step.err, step.held, highest); got != step.want {
			t.Errorf("step %d: longest wait = %v, want %v", i, got, step.want)
		}
	}
}

func TestDialTellsRefusedLoginFromOtherFailures(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusUnauthorized:        true,
		http.StatusForbidden:           true,
		http.StatusTooManyRequests:     true,
		http.StatusNotFound:            false,
		http.StatusInternalServerError: false,
		http.StatusServiceUnavailable:  false,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "no", status)
			}))
			defer srv.Close()
			c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), "key", "secret", nil, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
			err := c.connectAndServe(context.Background())
			if err == nil {
				t.Fatal("dial succeeded, want an error")
			}
			if got := errors.Is(err, errLoginRefused); got != want {
				t.Errorf("login refused = %v, want %v (err: %v)", got, want, err)
			}
		})
	}
}

func TestShutdownDoesNotLogAReconnect(t *testing.T) {
	greeted := make(chan struct{})
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
		close(greeted)
		_, _, _ = conn.ReadMessage() // until the client goes away
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		<-greeted
		cancel()
	}()

	var logs bytes.Buffer // read only after Run has returned
	c := NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), "key", "secret", nil, slog.New(slog.NewTextHandler(&logs, nil)), 0)
	if err := c.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want context.Canceled", err)
	}
	for _, line := range []string{"websocket session ended", "reconnecting to relay"} {
		if strings.Contains(logs.String(), line) {
			t.Errorf("shutdown logged %q:\n%s", line, logs.String())
		}
	}
}
