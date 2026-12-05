package smtp

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// Audit A8 (docs/security-audit-todo.md): connection limits were only applied
// in Backend.NewSession, which go-smtp calls on EHLO. A client that connected
// and never greeted (or sent NOOP now and then) was not counted by anything,
// so one address could hold sockets up to the fd limit. The accept limiter
// counts sockets where they are created.

func startLimitedListener(t *testing.T, maxTotal, maxPerIP int, exempt []*net.IPNet) (*AcceptLimiter, chan net.Conn) {
	t.Helper()
	return startLoggingLimitedListener(t, maxTotal, maxPerIP, exempt, nil)
}

func startLoggingLimitedListener(t *testing.T, maxTotal, maxPerIP int, exempt []*net.IPNet, logger *slog.Logger) (*AcceptLimiter, chan net.Conn) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := NewAcceptLimiter(raw, maxTotal, maxPerIP, exempt, logger)
	accepted := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() { l.Close() })
	return l, accepted
}

// dialAndProbe connects and reports whether the server kept the socket open.
func dialAndProbe(t *testing.T, addr net.Addr) (net.Conn, bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	// A refused socket is closed by the server: the read ends at once with
	// EOF/reset. A kept one stays silent until the deadline.
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err = c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		_ = c.SetReadDeadline(time.Time{})
		return c, true
	}
	if err != io.EOF && err == nil {
		t.Fatalf("unexpected data from a silent server")
	}
	c.Close()
	return nil, false
}

func waitAccepted(t *testing.T, ch chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("expected a connection to be accepted")
		return nil
	}
}

func TestAudit_AcceptLimiterCapsSocketsPerIPBeforeAnyGreeting(t *testing.T) {
	l, accepted := startLimitedListener(t, 100, 2, nil)

	// Two silent connections - no EHLO, nothing - take both slots.
	c1, ok1 := dialAndProbe(t, l.Addr())
	c2, ok2 := dialAndProbe(t, l.Addr())
	if !ok1 || !ok2 {
		t.Fatal("the first two connections must be accepted")
	}
	s1 := waitAccepted(t, accepted)
	waitAccepted(t, accepted)

	// A third from the same address is refused at accept.
	if _, ok := dialAndProbe(t, l.Addr()); ok {
		t.Fatal("a third socket from one IP at a per-IP limit of 2 must be refused")
	}
	if total, _ := l.Counts(); total != 2 {
		t.Fatalf("total = %d, want 2", total)
	}

	// Closing one (server side, as go-smtp does) frees exactly one slot.
	s1.Close()
	s1.Close() // double close must not free a second slot
	c1.Close()
	if total, _ := l.Counts(); total != 1 {
		t.Fatalf("total after one close = %d, want 1", total)
	}
	c3, ok := dialAndProbe(t, l.Addr())
	if !ok {
		t.Fatal("a slot freed by close must be usable again")
	}
	waitAccepted(t, accepted)
	if _, ok := dialAndProbe(t, l.Addr()); ok {
		t.Fatal("the limit must hold again after the freed slot is reused")
	}
	c2.Close()
	c3.Close()
}

func TestAudit_AcceptLimiterCapsTotalSockets(t *testing.T) {
	l, accepted := startLimitedListener(t, 3, 0, nil)
	var conns []net.Conn
	for i := 0; i < 3; i++ {
		c, ok := dialAndProbe(t, l.Addr())
		if !ok {
			t.Fatalf("connection %d must be accepted", i+1)
		}
		conns = append(conns, c)
		waitAccepted(t, accepted)
	}
	if _, ok := dialAndProbe(t, l.Addr()); ok {
		t.Fatal("a fourth socket at a total limit of 3 must be refused")
	}
	for _, c := range conns {
		c.Close()
	}
}

// With PROXY protocol the TCP peer is the load balancer, not the client, so
// trusted proxies are exempt from the per-IP count (the total still applies).
func TestAudit_AcceptLimiterExemptsTrustedProxiesFromPerIP(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	l, accepted := startLimitedListener(t, 4, 1, []*net.IPNet{loopback})
	var conns []net.Conn
	for i := 0; i < 4; i++ {
		c, ok := dialAndProbe(t, l.Addr())
		if !ok {
			t.Fatalf("connection %d from an exempt peer must be accepted", i+1)
		}
		conns = append(conns, c)
		waitAccepted(t, accepted)
	}
	if _, ok := dialAndProbe(t, l.Addr()); ok {
		t.Fatal("the total limit still applies to exempt peers")
	}
	for _, c := range conns {
		c.Close()
	}
}

// PR #29 review: the pre-session bound (PreSessionTimeout) and a session
// opening on the socket decide under one lock. A session that opened first
// keeps its socket however long it lasts, also through a second session on
// the same connection (after STARTTLS); once the bound has closed the socket,
// no session opens on it (NewSession refuses). A socket closed before the
// bound is not counted as closed by it.
func TestAudit_PreSessionBoundAndAnOpenedSessionExcludeEachOther(t *testing.T) {
	accept := func(t *testing.T) (*AcceptLimiter, net.Conn, net.Conn) {
		t.Helper()
		setForTest(t, &PreSessionTimeout, 100*time.Millisecond)
		l, accepted := startLimitedListener(t, 10, 0, nil)
		client, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		server := waitAccepted(t, accepted)
		t.Cleanup(func() { _ = server.Close() })
		return l, client, server
	}

	t.Run("session first", func(t *testing.T) {
		l, _, server := accept(t)
		if !openSessionOn(server) {
			t.Fatal("no session could open on a fresh socket")
		}
		time.Sleep(3 * PreSessionTimeout)
		if total, _ := l.Counts(); total != 1 {
			t.Errorf("open sockets = %d, want 1: the bound closed a socket after its session opened", total)
		}
		if !openSessionOn(server) {
			t.Error("a second session on the connection (after STARTTLS) could not open")
		}
		if n := l.ClosedBeforeSession(); n != 0 {
			t.Errorf("ClosedBeforeSession = %d, want 0", n)
		}
	})

	t.Run("bound first", func(t *testing.T) {
		l, client, server := accept(t)
		waitFor(t, "the bound to close the socket", func() bool {
			total, _ := l.Counts()
			return total == 0
		})
		if openSessionOn(server) {
			t.Error("a session opened on a socket the bound had closed")
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var ne net.Error
		if _, err := client.Read(make([]byte, 1)); err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("the client's socket is still open (read: %v)", err)
		}
		if n := l.ClosedBeforeSession(); n != 1 {
			t.Errorf("ClosedBeforeSession = %d, want 1", n)
		}
	})

	t.Run("closed first", func(t *testing.T) {
		l, _, server := accept(t)
		_ = server.Close()
		time.Sleep(3 * PreSessionTimeout)
		if n := l.ClosedBeforeSession(); n != 0 {
			t.Errorf("ClosedBeforeSession = %d, want 0: the socket was closed before the bound", n)
		}
		if total, _ := l.Counts(); total != 0 {
			t.Errorf("open sockets = %d, want 0", total)
		}
	})
}

// PR #29 review: every socket the pre-session bound closes is counted
// (ClosedBeforeSession) but logged at most once a second: a peer can open such
// sockets as fast as it can connect.
func TestAudit_PreSessionClosesAreLoggedAtMostOnceASecond(t *testing.T) {
	setForTest(t, &PreSessionTimeout, 100*time.Millisecond)
	logs := newHeldLog("")
	l, accepted := startLoggingLimitedListener(t, 0, 0, nil, slog.New(logs))
	const sockets = 10
	for i := 0; i < sockets; i++ {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		waitAccepted(t, accepted)
	}
	const line = "Closing connection - no session opened on it within the pre-session timeout"
	waitFor(t, "the bound to close every socket", func() bool { return l.ClosedBeforeSession() == sockets })
	// A close is counted before it is logged.
	waitFor(t, "a close to be logged", func() bool { return logs.count(line) > 0 })
	// The closes come within a fraction of a second: one line, two if they
	// span the turn of a second.
	if n := logs.count(line); n > 2 {
		t.Errorf("logged %d lines for %d closes, want 1 (2 across the turn of a second)", n, sockets)
	}
}
