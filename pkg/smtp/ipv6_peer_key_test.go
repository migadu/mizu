package smtp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"migadu/mizu/pkg/config"
)

// A11, revisited (docs/security-audit-todo.md): per-IP connection and rate
// limits count the exact peer address again. Keyed by the IPv6 /64, they
// pooled every host a large sender runs inside one /64 (Gmail's outbound hosts,
// for one) into a single budget: at max_connections_per_ip = 10 the eleventh
// socket from any of them was closed at accept, and an IP rate-limit dimension
// was shared by all of them, so legitimate mail was deferred. A host rotating
// through its /64 is bounded by the total caps instead.
//
// One peer still has one key: a 4-in-6 address (::ffff:192.0.2.1) is the IPv4
// address it carries. TestAudit_CanonicalIP (canonical_ip_test.go) pins the key
// itself.
//
// The auth brute-force tiers keep the /64 (bucketIP): there the 2^64 addresses
// of one allocation really are free identities for one attacker. Tiers 2 and 3
// are pinned by TestIPv6MemberBucketing and
// TestAudit_IPv6RemoteAddrIsNotTruncatedForAuth, tier 1 by
// TestAudit_AuthLimiterStillPoolsOneIPv6Prefix below.

// queuedListener hands out the connections a test queued, so the accept
// limiter sees peer addresses a loopback socket cannot have. It never blocks:
// with the queue empty, Accept fails.
type queuedListener struct{ conns chan net.Conn }

func (l *queuedListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	default:
		return nil, errors.New("no queued connection left")
	}
}

func (l *queuedListener) Close() error   { return nil }
func (l *queuedListener) Addr() net.Addr { return textAddr("192.0.2.254:25") }

// textAddr is a peer address as text. A *net.TCPAddr would already print a
// 4-in-6 address dotted; this one reaches the limiter's key as written.
type textAddr string

func (a textAddr) Network() string { return "tcp" }
func (a textAddr) String() string  { return string(a) }

// peerConn is a connection from one peer address. The accept limiter only
// reads the address and closes the connection; nothing else is implemented.
type peerConn struct {
	net.Conn // nil
	remote   net.Addr
}

func (c *peerConn) RemoteAddr() net.Addr { return c.remote }
func (c *peerConn) Close() error         { return nil }

// admitted queues a connection from each peer, then one from a sentinel
// address no limit touches, and accepts until the sentinel comes through. It
// returns the peers the limiter let through, in order; the others were closed
// at accept. Admitted connections stay open and keep their slots.
func admitted(t *testing.T, l *AcceptLimiter, q chan net.Conn, peers ...string) []string {
	t.Helper()
	const sentinel = "198.51.100.254:25"
	for _, p := range peers {
		q <- &peerConn{remote: textAddr(p)}
	}
	q <- &peerConn{remote: textAddr(sentinel)}

	var got []string
	for {
		c, err := l.Accept()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		if addr := c.RemoteAddr().String(); addr != sentinel {
			got = append(got, addr)
			continue
		}
		c.Close() // frees the sentinel's slot for the next call
		return got
	}
}

func TestAudit_AcceptLimiterCountsEachIPv6Address(t *testing.T) {
	newLimiter := func() (*AcceptLimiter, chan net.Conn) {
		q := make(chan net.Conn, 8)
		return NewAcceptLimiter(&queuedListener{conns: q}, 0, 1, nil, nil), q
	}

	t.Run("two hosts in one IPv6 prefix", func(t *testing.T) {
		l, q := newLimiter()
		if got := admitted(t, l, q, "[2001:db8:1:2::1]:25", "[2001:db8:1:2::2]:25"); len(got) != 2 {
			t.Fatalf("max_connections_per_ip = 1, two hosts of one /64: admitted %q, want both", got)
		}
		if got := admitted(t, l, q, "[2001:db8:1:2::1]:26"); len(got) != 0 {
			t.Fatal("a second socket from 2001:db8:1:2::1 at max_connections_per_ip = 1 was admitted")
		}
	})

	t.Run("4-in-6 is the IPv4 peer", func(t *testing.T) {
		l, q := newLimiter()
		if got := admitted(t, l, q, "[::ffff:192.0.2.1]:25", "192.0.2.1:25"); len(got) != 1 {
			t.Fatalf("max_connections_per_ip = 1, ::ffff:192.0.2.1 then 192.0.2.1: admitted %q, want only the first", got)
		}
	})
}

func TestAudit_ConnectionTrackerCountsEachIPv6Address(t *testing.T) {
	t.Run("two hosts in one IPv6 prefix", func(t *testing.T) {
		ct := NewConnectionTracker(0, 1, 0, nil)
		if _, err := ct.Acquire("[2001:db8:1:2::1]:5000"); err != nil {
			t.Fatalf("first host: %v", err)
		}
		if _, err := ct.Acquire("[2001:db8:1:2::2]:5000"); err != nil {
			t.Fatalf("second host of the same /64 at max_connections_per_ip = 1: %v", err)
		}
		if _, err := ct.Acquire("[2001:db8:1:2::1]:5001"); err == nil {
			t.Fatal("a second connection from 2001:db8:1:2::1 at max_connections_per_ip = 1 must be refused")
		}
		for ip, want := range map[string]int{
			"2001:db8:1:2::1":      1,
			"2001:DB8:1:2:0:0:0:1": 1, // another spelling of 2001:db8:1:2::1
			"2001:db8:1:2::2":      1,
			"2001:db8:1:2::3":      0,
		} {
			if got := ct.GetCountForIP(ip); got != want {
				t.Errorf("GetCountForIP(%q) = %d, want %d", ip, got, want)
			}
		}
	})

	t.Run("4-in-6 is the IPv4 peer", func(t *testing.T) {
		ct := NewConnectionTracker(0, 1, 0, nil)
		if _, err := ct.Acquire("[::ffff:192.0.2.1]:5000"); err != nil {
			t.Fatalf("4-in-6 peer: %v", err)
		}
		if _, err := ct.Acquire("192.0.2.1:5000"); err == nil {
			t.Fatal("192.0.2.1 is the peer ::ffff:192.0.2.1 already holds the one slot of: it must be refused")
		}
		// Either spelling of the peer reads its one connection.
		for _, ip := range []string{"192.0.2.1", "::ffff:192.0.2.1"} {
			if got := ct.GetCountForIP(ip); got != 1 {
				t.Errorf("GetCountForIP(%q) = %d, want 1", ip, got)
			}
		}
	})
}

func TestAudit_DistributedTrackerCountsEachIPv6Address(t *testing.T) {
	// No local per-IP limit: only global_max_per_ip can refuse.
	newTracker := func(t *testing.T) *DistributedTracker {
		dt := NewDistributedTracker(NewConnectionTracker(0, 0, 0, nil), nil, "", "",
			DistributedConfig{Hostname: "mx1.example.net", GlobalMaxPerIP: 1},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		t.Cleanup(dt.Stop)
		return dt
	}
	// peerReports installs a fresh connection snapshot from another node.
	peerReports := func(dt *DistributedTracker, conns map[string]int) {
		dt.peerMu.Lock()
		defer dt.peerMu.Unlock()
		dt.peerConnections["mx2.example.net"] = &PeerConnectionState{
			Hostname:    "mx2.example.net",
			Timestamp:   time.Now(),
			UpdatedAt:   time.Now(),
			Connections: conns,
		}
	}

	t.Run("two hosts in one IPv6 prefix", func(t *testing.T) {
		dt := newTracker(t)
		if _, err := dt.Acquire("[2001:db8:1:2::1]:5000"); err != nil {
			t.Fatalf("first host: %v", err)
		}
		if _, err := dt.Acquire("[2001:db8:1:2::2]:5000"); err != nil {
			t.Fatalf("second host of the same /64 at global_max_per_ip = 1: %v", err)
		}
		// What this node gossips is one count per address...
		if conns := dt.createSnapshot().Connections; len(conns) != 2 || conns["2001:db8:1:2::1"] != 1 || conns["2001:db8:1:2::2"] != 1 {
			t.Errorf("gossiped counts = %v, want 2001:db8:1:2::1 and 2001:db8:1:2::2 at 1 each", conns)
		}
		// ...and a peer's count adds to that same address only.
		peerReports(dt, map[string]int{"2001:db8:1:2::3": 1})
		if _, err := dt.Acquire("[2001:db8:1:2::3]:5000"); err == nil {
			t.Error("2001:db8:1:2::3 already has a connection on a peer: global_max_per_ip = 1 must refuse another")
		}
		if _, err := dt.Acquire("[2001:db8:1:2::4]:5000"); err != nil {
			t.Errorf("2001:db8:1:2::4 has no connection anywhere: %v", err)
		}
	})

	t.Run("4-in-6 is the IPv4 peer", func(t *testing.T) {
		dt := newTracker(t)
		peerReports(dt, map[string]int{"192.0.2.1": 1})
		if _, err := dt.Acquire("[::ffff:192.0.2.1]:5000"); err == nil {
			t.Fatal("::ffff:192.0.2.1 is 192.0.2.1, which has a connection on a peer: global_max_per_ip = 1 must refuse it")
		}
	})
}

func TestAudit_RateLimiterCountsEachIPv6Address(t *testing.T) {
	newLimiter := func(t *testing.T) *RateLimiter {
		rl := NewRateLimiter(config.RateLimitConfig{Enabled: true, Dimensions: []config.RateLimitDimension{
			{Name: "per_ip", Keys: []string{"IP"}, Unit: config.RateLimitUnitConnections, Limit: 1, WindowSeconds: 60},
		}}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		t.Cleanup(rl.Shutdown)
		return rl
	}
	// The dimension counts connections, so it is charged when the client greets.
	greet := func(rl *RateLimiter, ip string) error {
		return rl.CheckRateLimit(SessionContext{RemoteAddr: ip, Stage: StageConnect})
	}
	// ipKey is the IP dimension's composite key. The window key, which is what
	// the limiter gossips, is the dimension name, "|" and this key
	// ("per_ip|IP:192.0.2.1").
	ipKey := func(rl *RateLimiter, ip string) string {
		return rl.buildCompositeKey([]string{"IP"}, SessionContext{RemoteAddr: ip})
	}

	t.Run("two hosts in one IPv6 prefix", func(t *testing.T) {
		rl := newLimiter(t)
		if got := ipKey(rl, "2001:db8:1:2::1"); got != "IP:2001:db8:1:2::1" {
			t.Errorf("IP key of 2001:db8:1:2::1 = %q, want IP:2001:db8:1:2::1", got)
		}
		if err := greet(rl, "2001:db8:1:2::1"); err != nil {
			t.Fatalf("first host: %v", err)
		}
		if err := greet(rl, "2001:db8:1:2::2"); err != nil {
			t.Fatalf("second host of the same /64 at a per-IP limit of 1: %v", err)
		}
		if err := greet(rl, "2001:db8:1:2::1"); err == nil {
			t.Fatal("2001:db8:1:2::1 again at a per-IP limit of 1 must be refused")
		}
	})

	t.Run("4-in-6 is the IPv4 peer", func(t *testing.T) {
		rl := newLimiter(t)
		if got := ipKey(rl, "::ffff:192.0.2.1"); got != "IP:192.0.2.1" {
			t.Errorf("IP key of ::ffff:192.0.2.1 = %q, want IP:192.0.2.1", got)
		}
		if err := greet(rl, "::ffff:192.0.2.1"); err != nil {
			t.Fatalf("4-in-6 peer: %v", err)
		}
		if err := greet(rl, "192.0.2.1"); err == nil {
			t.Fatal("192.0.2.1 is the peer ::ffff:192.0.2.1 already used the limit of 1 for: it must be refused")
		}
	})
}

// The auth tiers keep the /64. Three failures for one user from three hosts of
// one /64 block that user from all of it (tier 1, IP+username); another user
// from the /64, or the same user from another /64, is not blocked.
func TestAudit_AuthLimiterStillPoolsOneIPv6Prefix(t *testing.T) {
	limiter := newAuditLimiter(t, config.ServerAuthRateLimitConfig{
		MaxAttemptsPerIPUsername: 3,
		MaxAttemptsPerIP:         100, // tier 2 stays out of the way
	})
	t.Cleanup(limiter.Shutdown)
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		limiter.RecordAuthAttempt(ctx, fmt.Sprintf("2001:db8:1:2::%d", i), "user@example.com", false)
	}
	if err := limiter.CanAttemptAuth(ctx, "2001:db8:1:2::ffff", "user@example.com"); err == nil {
		t.Error("3 failures for user@example.com from one /64 at max_attempts_per_ip_username = 3 must block it from the whole /64")
	}
	if err := limiter.CanAttemptAuth(ctx, "2001:db8:1:2::ffff", "other@example.com"); err != nil {
		t.Errorf("tier 1 blocks one user, not the /64: %v", err)
	}
	if err := limiter.CanAttemptAuth(ctx, "2001:db8:1:3::1", "user@example.com"); err != nil {
		t.Errorf("another /64 is another identity: %v", err)
	}
}
