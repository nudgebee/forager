package proxy

import (
	"net"
	"sync/atomic"
)

// CappedConn fails a read once the reply to one request passes Limit bytes. It is
// for a driver that holds a whole reply, or a large part of one, in memory before
// it returns any of it. The driver's pool drops the connection after the failed
// read. The limit is checked before each read, so a reply can pass it by up to one
// read buffer. It embeds a TCPConn because go-redis looks for its SyscallConn.
type CappedConn struct {
	*net.TCPConn
	Limit int64
	// OnLimit, when set, is called with each read that is refused. It is for a driver
	// that replaces the error with one of its own.
	OnLimit func()
	read    atomic.Int64
}

// Write starts a new request, and with it a new reply.
func (c *CappedConn) Write(b []byte) (int, error) {
	c.read.Store(0)
	return c.TCPConn.Write(b)
}

func (c *CappedConn) Read(b []byte) (int, error) {
	if c.read.Load() > c.Limit {
		if c.OnLimit != nil {
			c.OnLimit()
		}
		return 0, ErrResultTooLarge
	}
	n, err := c.TCPConn.Read(b)
	c.read.Add(int64(n))
	return n, err
}
