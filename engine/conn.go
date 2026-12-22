package engine

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn.local/core/path"
)

// reasonClosed is the ConnClosed reason when either side ended the
// connection normally (not through Close/ClosePath).
const reasonClosed = path.ReasonClosed

// trackedConn wraps the connection returned by the last hop. Counters are
// atomics so the data path takes no lock; the monitor samples them.
//
// It deliberately does not expose Upstream(): sing's copy loop would unwrap
// it and the counters would stop. The price is that splice/sendfile
// shortcuts are off for mesh connections.
type trackedConn struct {
	net.Conn
	id    path.ConnID
	path  *meshPath
	rec   *dialRecord
	owner *meshOutbound

	tx, rx       atomic.Uint64
	lastRx       atomic.Int64 // unix nanos
	pendingSince atomic.Int64 // unix nanos of first write not followed by a read
	emitMu       sync.Mutex   // serialises ConnOpened before ConnClosed
	closeOnce    sync.Once
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rx.Add(uint64(n))
		c.lastRx.Store(time.Now().UnixNano())
		c.pendingSince.Store(0)
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.tx.Add(uint64(n))
		c.pendingSince.CompareAndSwap(0, time.Now().UnixNano())
	}
	return n, err
}

// Close is called by the engine's copy loop when either side ends.
func (c *trackedConn) Close() error { return c.closeWith(reasonClosed) }

// closeWith closes the connection and, on forced close (CloseConn/ClosePath),
// its outer sockets so a frozen TLS/Reality close_notify write cannot keep a
// dead socket alive. Normal close leaves multiplexed outer sockets intact so
// concurrent streams and NewHandshake=false probes reuse them.
func (c *trackedConn) closeWith(reason path.ReasonCode) error {
	c.closeOnce.Do(func() { c.owner.connClosed(c, reason) })
	err := c.Conn.Close()
	if reason != reasonClosed {
		c.rec.closeAll()
	}
	return err
}

func (c *trackedConn) sample() path.ConnSample {
	s := path.ConnSample{Conn: c.id, Path: c.path.id, TxBytes: c.tx.Load(), RxBytes: c.rx.Load()}
	if v := c.lastRx.Load(); v != 0 {
		s.LastRx = time.Unix(0, v)
	}
	if v := c.pendingSince.Load(); v != 0 {
		s.PendingSince = time.Unix(0, v)
	}
	return s
}
