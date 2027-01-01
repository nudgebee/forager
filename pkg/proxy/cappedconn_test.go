package proxy

import (
	"errors"
	"io"
	"net"
	"testing"
)

func TestCappedConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		server, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = server.Close() }()
		request := make([]byte, 1)
		for _, size := range []int{80, 80, 1000} {
			if _, err := io.ReadFull(server, request); err != nil {
				return
			}
			_, _ = server.Write(make([]byte, size))
		}
	}()
	tcp, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	c := &CappedConn{TCPConn: tcp.(*net.TCPConn), Limit: 100}

	for i := range 2 { // together they are over the limit, but each is its own reply
		if _, err := c.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 80)); err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
	}
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{c}, make([]byte, 10)); !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("want ErrResultTooLarge, got %v", err)
	}
}
