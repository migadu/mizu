package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gosmtp "github.com/migadu/go-smtp"
	proxyproto "github.com/pires/go-proxyproto"

	"migadu/mizu/pkg/stats"
)

// PR #29 review: go-smtp v1.0.3 arms the read deadline itself before every
// read of the client's input, overwriting whatever a session callback left on
// the socket, and enforces a whole-session limit only through
// Conn.SetSessionDeadline. Mizu set ReadTimeout (timeout_seconds) and nothing
// else, so:
//   - a stall inside a message body got timeout_seconds instead of
//     DataBlockTimeout, and a body trickled a byte at a time had no ceiling;
//   - the 421 built after a failed body read never reached the client: the
//     session closed the socket before returning it;
//   - go-smtp answers NOOP and VRFY itself, and RSET with no more than a call
//     to Session.Reset, which cannot refuse, before the greeting as after it.
//     So neither Mizu's session deadline (checked in its callbacks) nor,
//     before the first greeting, anything at all ended a client that kept
//     sending them: one host could hold every accept-limiter slot forever.
// These tests run a relay wired as cmd/mizu-server wires one: go-smtp's
// timeouts from ApplyTimeouts (which newSMTPServer calls; tested there),
// sockets counted by an AcceptLimiter.

// setForTest sets *v to d until the test ends. Set every budget a test
// shrinks before serveTimeoutRelay: ApplyTimeouts and NewAcceptLimiter read
// them there.
func setForTest(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

type timeoutRelayOptions struct {
	commandTimeout time.Duration                   // timeout_seconds
	maxSockets     int                             // the accept limiter's total; 0 = unlimited
	starttls       *tls.Config                     // offer STARTTLS with this config
	wrap           func(net.Listener) net.Listener // listeners above the accept limiter
	setup          func(*Backend)                  // changes the backend before the server starts
}

type timeoutRelay struct {
	addr    string
	be      *Backend
	limiter *AcceptLimiter
	bodies  func() []string
}

// serveTimeoutRelay serves a relay that delivers to an HTTP backend accepting
// every message.
func serveTimeoutRelay(t *testing.T, o timeoutRelayOptions) *timeoutRelay {
	t.Helper()
	url, bodies := deliveredBodies(t)
	be := createTestBackendWithURL(t, url)
	if o.setup != nil {
		o.setup(be)
	}
	srv := gosmtp.NewServer(be)
	srv.Domain = "test.example.com"
	srv.TLSConfig = o.starttls
	ApplyTimeouts(srv, o.commandTimeout)

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	limiter := NewAcceptLimiter(raw, o.maxSockets, 0, nil, be.Logger)
	var ln net.Listener = limiter
	if o.wrap != nil {
		ln = o.wrap(limiter)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln)
	}()
	// The test's clients are closed first (their cleanups were registered
	// later); Shutdown then waits for every connection's goroutine, so none
	// outlives the test and its budgets.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
		<-served
	})
	return &timeoutRelay{addr: raw.Addr().String(), be: be, limiter: limiter, bodies: bodies}
}

// expectSockets waits for the accept limiter to count want open sockets.
func (r *timeoutRelay) expectSockets(t *testing.T, want int) {
	t.Helper()
	waitFor(t, "the accept limiter to count the open sockets", func() bool {
		total, _ := r.limiter.Counts()
		return total == want
	})
}

// write sends raw bytes, with no line ending added.
func (c *unitTestClient) write(s string) {
	c.t.Helper()
	if _, err := c.conn.Write([]byte(s)); err != nil {
		c.t.Fatalf("write %q: %v", s, err)
	}
}

// startMessage opens a transaction and sends DATA.
func startMessage(c *unitTestClient) {
	c.t.Helper()
	c.expect("MAIL FROM:<sender@example.org>", "250")
	c.expect("RCPT TO:<rcpt@example.net>", "250")
	c.expect("DATA", "354")
}

// noopUntilClosed sends NOOP every interval until a reply is not 250 or the
// connection fails, for at most limit. It returns the reply that was not 250
// ("" if the connection ended without one) and when the connection ended: the
// zero time if it was still answering NOOP at limit. After a reply other than
// 250 the connection must be closed (expectClosed).
func noopUntilClosed(t *testing.T, c *unitTestClient, interval, limit time.Duration) (string, time.Time) {
	t.Helper()
	start := time.Now()
	_ = c.conn.SetDeadline(start.Add(limit + 5*time.Second))
	for time.Since(start) < limit {
		if _, err := c.conn.Write([]byte("NOOP\r\n")); err != nil {
			return "", time.Now()
		}
		line, err := c.r.ReadString('\n')
		if err != nil {
			return "", time.Now()
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "250") {
			ended := time.Now()
			expectClosed(t, c, fmt.Sprintf("%q", line))
			return line, ended
		}
		time.Sleep(interval)
	}
	return "", time.Time{}
}

// expectClosed fails unless the server has closed the connection after what
// came last (a reply, or an event): the next read must end in EOF or another
// error. Data is a connection still in use, and a timeout is a socket left
// open and silent.
func expectClosed(t *testing.T, c *unitTestClient, after string) {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	extra, err := c.r.ReadString('\n')
	var ne net.Error
	switch {
	case err == nil:
		t.Errorf("after %s the connection is still open: read %q", after, strings.TrimSpace(extra))
	case errors.As(err, &ne) && ne.Timeout():
		t.Errorf("after %s the connection is still open: nothing read, and not closed, within 2s", after)
	}
}

// expectCutBetween fails unless the connection ended within [from, to] of
// since, with a 421 4.4.2 reply when wantReply is set and without a reply
// otherwise.
func expectCutBetween(t *testing.T, what string, reply string, ended, since time.Time, from, to time.Duration, wantReply bool) {
	t.Helper()
	if ended.IsZero() {
		t.Errorf("%s: still open when the client gave up, want it closed between %v and %v", what, from, to)
		return
	}
	if at := ended.Sub(since); at < from || at > to {
		t.Errorf("%s: closed %v later, want between %v and %v", what, at, from, to)
	}
	switch {
	case wantReply && !strings.HasPrefix(reply, "421 4.4.2 "):
		t.Errorf("%s: closed with reply %q, want 421 4.4.2 first", what, reply)
	case !wantReply && reply != "":
		t.Errorf("%s: closed with reply %q, want none", what, reply)
	}
}

// A pause inside the body is bounded by DataBlockTimeout, not by
// timeout_seconds, which go-smtp applied to every content read: with
// timeout_seconds = 10 a mobile client pausing 10 s mid-body was dropped.
func TestAudit_StallInTheBodyGetsTheDataBlockTimeout(t *testing.T) {
	setForTest(t, &DataBlockTimeout, 3*time.Second)
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 300 * time.Millisecond})

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO client.example.org", "250")
	startMessage(c)
	half := len(greetingTestMessage) / 2
	c.write(greetingTestMessage[:half])
	time.Sleep(time.Second) // over 3x the command timeout, a third of the block timeout
	c.expect(greetingTestMessage[half:]+"\r\n.", "250")
	if got := relay.bodies(); len(got) != 1 {
		t.Errorf("delivered %d messages, want 1", len(got))
	}
}

// A body trickled a byte at a time never stalls, so the per-wait timeout never
// fires: DataPhaseBudget bounds the whole body. The client is told why (421)
// before the connection closes, and it does close, which gives the accept slot
// back: the session used to close the socket before go-smtp could write that
// reply.
func TestAudit_TrickledBodyIsCutAtTheDataPhaseBudget(t *testing.T) {
	setForTest(t, &DataPhaseBudget, 600*time.Millisecond)
	setForTest(t, &DataBlockTimeout, 3*time.Second)
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO client.example.org", "250")
	startMessage(c)
	start := time.Now()
	stop := make(chan struct{})
	defer close(stop)
	go trickle(c.conn, stop)

	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := c.r.ReadString('\n')
	at := time.Since(start)
	if err != nil {
		t.Fatalf("no reply %v into a trickled body with a DataPhaseBudget of %v: %v", at, DataPhaseBudget, err)
	}
	if !strings.HasPrefix(line, "421 4.4.2 ") {
		t.Errorf("trickled body cut off with %q, want 421 4.4.2", strings.TrimSpace(line))
	}
	if at < DataPhaseBudget*8/10 || at > 3*time.Second {
		t.Errorf("reply %v after the 354, want it at the DataPhaseBudget of %v", at, DataPhaseBudget)
	}
	expectClosed(t, c, fmt.Sprintf("%q", strings.TrimSpace(line)))
	relay.expectSockets(t, 0)
	if got := relay.bodies(); len(got) != 0 {
		t.Errorf("delivered %d messages, want none", len(got))
	}
}

// trickle writes one byte every 20ms until stop is closed or a write fails.
func trickle(conn net.Conn, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(20 * time.Millisecond):
		}
		if _, err := conn.Write([]byte("x")); err != nil {
			return
		}
	}
}

// A BDAT transfer is any number of chunks, each bounded by DataPhaseBudget on
// its own: the session deadline bounds the transfer as a whole, and closes the
// connection.
func TestAudit_ChunkedTransferIsCutAtTheSessionDeadline(t *testing.T) {
	setForTest(t, &SessionDeadline, 600*time.Millisecond)
	setForTest(t, &DataPhaseBudget, 300*time.Millisecond) // reserved at the first chunk: below the session deadline
	setForTest(t, &DataBlockTimeout, 3*time.Second)
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

	c := dialUnitTestClient(t, relay.addr)
	greeted := time.Now()
	c.expect("EHLO client.example.org", "250")
	c.expect("MAIL FROM:<sender@example.org>", "250")
	c.expect("RCPT TO:<rcpt@example.net>", "250")

	_ = c.conn.SetDeadline(time.Now().Add(8 * time.Second))
	var reply string
	var ended time.Time
	for time.Since(greeted) < 4*time.Second {
		if _, err := c.conn.Write([]byte("BDAT 1\r\nx")); err != nil {
			ended = time.Now()
			break
		}
		line, err := c.r.ReadString('\n')
		if err != nil {
			ended = time.Now()
			break
		}
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "250") {
			reply, ended = line, time.Now()
			expectClosed(t, c, fmt.Sprintf("%q", line))
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if ended.IsZero() {
		t.Fatalf("BDAT chunks still accepted 4s after the greeting, with a session deadline of %v", SessionDeadline)
	}
	expectCutBetween(t, "chunked transfer", reply, ended, greeted, SessionDeadline*8/10, 3*time.Second, true)
	relay.expectSockets(t, 0)
	if got := relay.bodies(); len(got) != 0 {
		t.Errorf("delivered %d messages, want none", len(got))
	}
}

// go-smtp answers NOOP itself, so only its own session deadline can end a
// session that sends nothing else; Mizu's was checked in its callbacks only.
// The deadline closes the connection, which gives back its accept slot. Only
// a delivery and a message body move it (extendSessionDeadline,
// ensureSessionBudget), so the commands a client can send without starting a
// body keep no session either.
func TestAudit_NOOPsCannotKeepASessionPastItsDeadline(t *testing.T) {
	t.Run("after a greeting", func(t *testing.T) {
		setForTest(t, &SessionDeadline, 600*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, maxSockets: 3})

		c := dialUnitTestClient(t, relay.addr)
		greeted := time.Now()
		c.expect("EHLO client.example.org", "250")
		reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
		expectCutBetween(t, "NOOPs after a greeting", reply, ended, greeted, SessionDeadline*8/10, 3*time.Second, true)
		relay.expectSockets(t, 0)
		waitFor(t, "the session to be logged out", func() bool { return relay.be.ActiveSessionCount.Load() == 0 })
	})

	// A repeated greeting keeps the session (greetAgain) and must not move
	// the deadline go-smtp enforces either.
	t.Run("after a repeated greeting", func(t *testing.T) {
		setForTest(t, &SessionDeadline, 800*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

		c := dialUnitTestClient(t, relay.addr)
		greeted := time.Now()
		c.expect("EHLO client.example.org", "250")
		time.Sleep(600 * time.Millisecond)
		c.expect("EHLO again.example.org", "250")
		reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
		// Restarted by the second greeting, it would end 1400ms after the first.
		expectCutBetween(t, "NOOPs after a repeated greeting", reply, ended, greeted, SessionDeadline*8/10, 1200*time.Millisecond, true)
		relay.expectSockets(t, 0)
	})

	// MAIL, RCPT and RSET reach the session (Mail, Rcpt, Reset), VRFY does
	// not, and none starts a body. They stop halfway to the deadline, so that
	// it passes during NOOPs, which only go-smtp answers: a MAIL arriving just
	// then could also be refused by the session's own check, a moment after
	// go-smtp's.
	t.Run("after MAIL, RCPT, RSET and VRFY", func(t *testing.T) {
		setForTest(t, &SessionDeadline, 800*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

		c := dialUnitTestClient(t, relay.addr)
		greeted := time.Now()
		c.expect("EHLO client.example.org", "250")
		for time.Since(greeted) < SessionDeadline/2 {
			c.expect("MAIL FROM:<sender@example.org>", "250")
			c.expect("RCPT TO:<rcpt@example.net>", "250")
			c.expect("VRFY rcpt@example.net", "252")
			c.expect("RSET", "250")
			time.Sleep(20 * time.Millisecond)
		}
		reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
		// Restarted by the last of those commands, it would end 1200ms or more
		// after the greeting.
		expectCutBetween(t, "NOOPs after MAIL, RCPT, RSET and VRFY", reply, ended, greeted, SessionDeadline*8/10, 1100*time.Millisecond, true)
		relay.expectSockets(t, 0)
	})
}

// STARTTLS hands the connection to a new session, but go-smtp keeps the
// connection's session deadline: until a greeting opens that session, the
// first one's deadline bounds the connection. The session the greeting after
// STARTTLS opens has a deadline of its own, as it has a connection slot of its
// own (STARTTLS is offered once per connection).
func TestAudit_STARTTLSKeepsTheSessionDeadline(t *testing.T) {
	serverTLS, clientTLS := greetingTLS(t)

	t.Run("no greeting after STARTTLS", func(t *testing.T) {
		setForTest(t, &SessionDeadline, 600*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, starttls: serverTLS})

		c := dialUnitTestClient(t, relay.addr)
		greeted := time.Now()
		c.expect("EHLO client.example.org", "250")
		startTLS(c, clientTLS)
		reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
		expectCutBetween(t, "NOOPs after STARTTLS", reply, ended, greeted, SessionDeadline*8/10, 3*time.Second, true)
		relay.expectSockets(t, 0)
	})

	t.Run("the session after STARTTLS sets its own", func(t *testing.T) {
		setForTest(t, &SessionDeadline, 800*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, starttls: serverTLS})

		c := dialUnitTestClient(t, relay.addr)
		c.expect("EHLO client.example.org", "250")
		startTLS(c, clientTLS)
		time.Sleep(400 * time.Millisecond)
		greeted := time.Now()
		c.expect("EHLO client.example.org", "250")
		reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
		// The first session's deadline would end it 400ms after this greeting.
		expectCutBetween(t, "NOOPs after the greeting that followed STARTTLS", reply, ended, greeted, SessionDeadline*8/10, 3*time.Second, true)
		relay.expectSockets(t, 0)
	})
}

// Before a greeting there is no session, so no session deadline: go-smtp
// answers NOOP and re-arms timeout_seconds for every command. A socket the
// accept limiter counts is closed if no session opens on it within
// PreSessionTimeout, which gives its slot back; clients turned away while the
// slots were held get in again.
func TestAudit_NOOPsWithoutAGreetingAreCutAtThePreSessionBound(t *testing.T) {
	setForTest(t, &PreSessionTimeout, 600*time.Millisecond)
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, maxSockets: 3})

	type result struct {
		reply string
		ended time.Time
	}
	start := time.Now()
	results := make(chan result, 3)
	for i := 0; i < 3; i++ {
		c := dialUnitTestClient(t, relay.addr)
		go func() {
			reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
			results <- result{reply, ended}
		}()
	}

	if !refusedAtAccept(t, relay.addr) {
		t.Error("a fourth socket got in while three held a total limit of 3")
	}

	for i := 0; i < 3; i++ {
		r := <-results
		// Closed without a reply: the limiter is below TLS.
		expectCutBetween(t, "NOOPs without a greeting", r.reply, r.ended, start, PreSessionTimeout*8/10, 3*time.Second, false)
	}
	relay.expectSockets(t, 0)
	if n := relay.limiter.ClosedBeforeSession(); n != 3 {
		t.Errorf("ClosedBeforeSession = %d, want 3", n)
	}

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO client.example.org", "250")
	c.expect("QUIT", "221")
}

// refusedAtAccept reports whether a connection to addr is closed without a
// banner, as the accept limiter closes a socket over its limit.
func refusedAtAccept(t *testing.T, addr string) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err == nil {
		return false // a banner: accepted
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection neither refused nor greeted within a second (read %q)", line)
	}
	return true
}

// NewSession refuses a greeting for reasons a client controls: how often it
// connects, how many connections it holds, its address's reverse DNS or its
// reputation. A refused greeting opens no session, so go-smtp sets no session
// deadline, keeps the connection open and goes on answering NOOP: only the
// pre-session bound ends it. NewSession must end that bound only where the
// session opens, after every refusal; ended at the greeting, it would let a
// refused client keep its accept slot for good. Reputation is the last
// refusal NewSession makes, so it also covers the reverse-DNS one before it,
// which would need a resolver here.
func TestAudit_RefusedGreetingLeavesThePreSessionBoundRunning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse func(t *testing.T, be *Backend) // makes NewSession refuse 127.0.0.1
	}{
		{"rate limit", func(t *testing.T, be *Backend) {
			be.RateLimiter = rateLimiterFromTOML(t, oneDimensionTOML(`["IP"]`, 1, "connections"))
			if err := be.RateLimiter.CheckRateLimit(SessionContext{RemoteAddr: "127.0.0.1", Stage: StageConnect}); err != nil {
				t.Fatalf("charging the one connection allowed: %v", err)
			}
		}},
		{"connection limit", func(t *testing.T, be *Backend) {
			be.ConnTracker = NewConnectionTracker(100, 1, 0, nil)
			t.Cleanup(be.ConnTracker.Stop)
			lease, err := be.ConnTracker.Acquire("127.0.0.1")
			if err != nil {
				t.Fatalf("taking the one connection allowed: %v", err)
			}
			t.Cleanup(lease.Release)
		}},
		{"poor reputation", func(t *testing.T, be *Backend) {
			manager := stats.NewManager(true, time.Hour, "", false, 0, nil, 0, 0, 0, nil)
			manager.Start()
			t.Cleanup(manager.Stop)
			be.StatsManager = stats.NewServerRecorder(manager, be.ServerConfig.Name, 0, 0)
			be.ServerConfig.Reputation.Enabled = true
			be.StatsManager.RecordDNSBLHit("127.0.0.1", 100)
			waitFor(t, "127.0.0.1 to have a poor reputation", func() bool {
				deny, _ := be.StatsManager.CheckIPReputation("127.0.0.1")
				return deny
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setForTest(t, &PreSessionTimeout, 600*time.Millisecond)
			relay := serveTimeoutRelay(t, timeoutRelayOptions{
				commandTimeout: 3 * time.Second,
				setup:          func(be *Backend) { tc.refuse(t, be) },
			})

			start := time.Now()
			c := dialUnitTestClient(t, relay.addr)
			c.expect("EHLO client.example.org", "421")
			reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
			// Closed without a reply: the limiter is below TLS.
			expectCutBetween(t, "NOOPs after a refused greeting", reply, ended, start, PreSessionTimeout*8/10, 3*time.Second, false)
			relay.expectSockets(t, 0)
			if n := relay.limiter.ClosedBeforeSession(); n != 1 {
				t.Errorf("ClosedBeforeSession = %d, want 1", n)
			}
		})
	}
}

// A session that keeps delivering keeps its connection: every delivered
// message restarts the session deadline (extendSessionDeadline), in go-smtp
// too. The messages are further apart than the DataPhaseBudget each DATA
// reserves, which would otherwise carry the session from one to the next.
func TestAudit_DeliveriesKeepTheSessionPastItsFirstDeadline(t *testing.T) {
	setForTest(t, &SessionDeadline, time.Second)
	setForTest(t, &DataPhaseBudget, 400*time.Millisecond)
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

	c := dialUnitTestClient(t, relay.addr)
	_ = c.conn.SetDeadline(time.Now().Add(10 * time.Second))
	greeted := time.Now()
	c.expect("EHLO client.example.org", "250")
	sent := 0
	for time.Since(greeted) < 3*SessionDeadline {
		sendGreetingTestMessage(t, c)
		sent++
		time.Sleep(600 * time.Millisecond)
	}
	c.expect("NOOP", "250")
	c.expect("QUIT", "221")
	if got := relay.bodies(); len(got) != sent {
		t.Errorf("delivered %d messages, want %d", len(got), sent)
	}
}

// Data reserves DataPhaseBudget of the session deadline (ensureSessionBudget),
// so a message started just before the deadline gets the whole budget, in
// go-smtp too, which caps every wait for the body by the session deadline.
// For DATA the reservation comes before any of the body is read. For BDAT,
// go-smtp runs Data on a goroutine of its own and may already be waiting for
// the first chunk, with a read deadline armed from the old session deadline:
// readMessageData's socket deadline is what carries the reservation to that
// read, outside two windows in go-smtp's arming (see readMessageData), which
// this test would see as a 421. The chunk is sent apart from its command, as
// one buffered with it would not wait.
func TestAudit_DataGetsItsBudgetNearTheSessionDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(c *unitTestClient) // starts the body, then ends it past the old deadline
	}{
		{"DATA", func(c *unitTestClient) {
			c.expect("DATA", "354")
			half := len(greetingTestMessage) / 2
			c.write(greetingTestMessage[:half])
			time.Sleep(600 * time.Millisecond) // past the deadline the session had before DATA
			c.expect(greetingTestMessage[half:]+"\r\n.", "250")
		}},
		{"BDAT", func(c *unitTestClient) {
			c.write(fmt.Sprintf("BDAT %d LAST\r\n", len(greetingTestMessage)))
			time.Sleep(600 * time.Millisecond) // past the deadline the session had before BDAT
			c.write(greetingTestMessage)
			c.expect("", "250")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setForTest(t, &SessionDeadline, 500*time.Millisecond)
			setForTest(t, &DataPhaseBudget, 3*time.Second)
			setForTest(t, &DataBlockTimeout, 2*time.Second)
			relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 2 * time.Second})

			c := dialUnitTestClient(t, relay.addr)
			greeted := time.Now()
			c.expect("EHLO client.example.org", "250")
			c.expect("MAIL FROM:<sender@example.org>", "250")
			c.expect("RCPT TO:<rcpt@example.net>", "250")
			time.Sleep(300*time.Millisecond - time.Since(greeted))
			tc.send(c)
			if got := relay.bodies(); len(got) != 1 {
				t.Errorf("delivered %d messages, want 1", len(got))
			}
		})
	}
}

// The wait for a BDAT transfer's first chunk is the one wait whose bound is
// not go-smtp's: go-smtp starts Data on a goroutine of its own, arms that read
// at once and does not re-arm it until bytes arrive, so once readMessageData's
// socket deadline has replaced the one go-smtp armed (the BDAT case above),
// the value readMessageData set alone bounds the wait, not DataPhaseBudget or
// the session deadline. A client that sends BDAT and nothing more must be cut
// at DataBlockTimeout, like any stall inside a body: cut later, it keeps its
// session and accept slot longer; cut sooner, a client that pauses before its
// chunk is cut off.
func TestAudit_StallBeforeTheFirstBDATChunkIsCutAtTheDataBlockTimeout(t *testing.T) {
	setForTest(t, &SessionDeadline, 10*time.Second)
	setForTest(t, &DataPhaseBudget, 4*time.Second)
	setForTest(t, &DataBlockTimeout, time.Second) // well below both
	relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO client.example.org", "250")
	c.expect("MAIL FROM:<sender@example.org>", "250")
	c.expect("RCPT TO:<rcpt@example.net>", "250")
	c.write(fmt.Sprintf("BDAT %d LAST\r\n", len(greetingTestMessage))) // and never the chunk
	sent := time.Now()

	_ = c.conn.SetReadDeadline(sent.Add(5 * time.Second))
	line, err := c.r.ReadString('\n')
	at := time.Since(sent).Round(time.Millisecond)
	if err != nil {
		t.Fatalf("no reply %v after a BDAT whose chunk never came (DataBlockTimeout %v, DataPhaseBudget %v, SessionDeadline %v): %v",
			at, DataBlockTimeout, DataPhaseBudget, SessionDeadline, err)
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "421 4.4.2 ") {
		t.Errorf("BDAT without its chunk answered %q, want 421 4.4.2", line)
	}
	if at < DataBlockTimeout*8/10 || at > DataBlockTimeout*3/2 {
		t.Errorf("reply %v after the BDAT command, want it at the DataBlockTimeout of %v", at, DataBlockTimeout)
	}
	expectClosed(t, c, fmt.Sprintf("%q", line))
	relay.expectSockets(t, 0)
	if got := relay.bodies(); len(got) != 0 {
		t.Errorf("delivered %d messages, want none", len(got))
	}
}

// Left open (A8 in docs/security-audit-todo.md): Data makes that reservation
// before it reads the body, at every DATA and at the first chunk of every BDAT
// transfer, whether the message is then delivered or not, and go-smtp enforces
// the deadline it moved. So a client whose messages are refused or fail keeps
// its session, and its accept slot, past SessionDeadline by starting one more
// often than every DataPhaseBudget. The test pins that as the audit records
// it, and the candidate fix (no second reservation without a delivery in
// between) turns its first half around. Its second half pins what one
// reservation is worth: once the client stops, the session ends
// DataPhaseBudget after the last message started, not SessionDeadline after,
// as it would if a refused message counted as delivered.
func TestAudit_UndeliveredMessagesStillReserveTheDataBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int                     // the delivery backend's answer to every message
		send   func(c *unitTestClient) // one transaction, which delivers nothing
	}{
		{"DATA, delivery failing", http.StatusInternalServerError, func(c *unitTestClient) {
			startMessage(c)
			c.expect(greetingTestMessage+"\r\n.", "451")
		}},
		{"BDAT, delivery refused", http.StatusForbidden, func(c *unitTestClient) {
			c.expect("MAIL FROM:<sender@example.org>", "250")
			c.expect("RCPT TO:<rcpt@example.net>", "250")
			c.write(fmt.Sprintf("BDAT %d LAST\r\n%s", len(greetingTestMessage), greetingTestMessage))
			c.expect("", "550")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setForTest(t, &SessionDeadline, 1200*time.Millisecond)
			setForTest(t, &DataPhaseBudget, 400*time.Millisecond)
			var posts atomic.Int64
			relay := serveTimeoutRelay(t, timeoutRelayOptions{
				commandTimeout: 3 * time.Second,
				setup: func(be *Backend) {
					be.ServerConfig.Delivery.URL = refusingDelivery(t, tc.status, &posts)
				},
			})

			c := dialUnitTestClient(t, relay.addr)
			greeted := time.Now()
			c.expect("EHLO client.example.org", "250")
			var last time.Time
			sent := 0
			for time.Since(greeted) < 2*SessionDeadline {
				last = time.Now()
				tc.send(c)
				sent++
				time.Sleep(DataPhaseBudget / 8)
			}
			c.expect("NOOP", "250")
			if total, _ := relay.limiter.Counts(); total != 1 {
				t.Errorf("open sockets = %d two session deadlines in, want 1", total)
			}
			if n := posts.Load(); n != int64(sent) {
				t.Errorf("the delivery backend refused %d messages, want all %d", n, sent)
			}

			reply, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*time.Second)
			// A whole SessionDeadline from the last message would end it 1200ms
			// after that message started.
			expectCutBetween(t, "NOOPs after the last refused message", reply, ended, last, DataPhaseBudget*8/10, (DataPhaseBudget+SessionDeadline)/2, true)
			relay.expectSockets(t, 0)
		})
	}
}

// refusingDelivery serves, until the test ends, a delivery backend that
// answers every message with status, counting them in posts, and returns its
// URL.
func refusingDelivery(t *testing.T, status int, posts *atomic.Int64) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		posts.Add(1)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The bound on a socket without a session ends when a session opens on it,
// however the connection is wrapped: NewSession finds the accept limiter's
// connection under TLS, implicit or begun with STARTTLS, and under PROXY
// protocol. A second session on the connection, after STARTTLS, opens on the
// same socket.
func TestAudit_PreSessionBoundEndsWhenTheSessionOpens(t *testing.T) {
	serverTLS, clientTLS := greetingTLS(t)

	// talk keeps the session busy for three times the bound, then delivers.
	talk := func(t *testing.T, relay *timeoutRelay, c *unitTestClient) {
		t.Helper()
		if _, ended := noopUntilClosed(t, c, 20*time.Millisecond, 3*PreSessionTimeout); !ended.IsZero() {
			t.Fatalf("session closed while the client kept it busy: the pre-session bound (%v) must end when the session opens", PreSessionTimeout)
		}
		sendGreetingTestMessage(t, c)
		c.expect("QUIT", "221")
		if got := relay.bodies(); len(got) != 1 {
			t.Errorf("delivered %d messages, want 1", len(got))
		}
	}

	t.Run("plain", func(t *testing.T) {
		setForTest(t, &PreSessionTimeout, 300*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second})
		c := dialUnitTestClient(t, relay.addr)
		c.expect("EHLO client.example.org", "250")
		talk(t, relay, c)
	})

	// go-smtp v1.0.3 takes STARTTLS before any greeting (handleStartTLS checks
	// for none), so the first session on a STARTTLS port can open under TLS:
	// NewSession finds the limiter's connection under the *tls.Conn (NetConn).
	t.Run("STARTTLS before the greeting", func(t *testing.T) {
		setForTest(t, &PreSessionTimeout, 300*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, starttls: serverTLS})
		c := dialUnitTestClient(t, relay.addr)
		startTLS(c, clientTLS)
		c.expect("EHLO client.example.org", "250")
		talk(t, relay, c)
	})

	// Greeted first, the connection ended the bound with its first session,
	// on the plain socket. The greeting after STARTTLS opens a second session
	// on that socket, which must open too and leave the bound ended.
	t.Run("STARTTLS after a greeting", func(t *testing.T) {
		setForTest(t, &PreSessionTimeout, 300*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{commandTimeout: 3 * time.Second, starttls: serverTLS})
		c := dialUnitTestClient(t, relay.addr)
		c.expect("EHLO client.example.org", "250")
		startTLS(c, clientTLS)
		c.expect("EHLO client.example.org", "250")
		talk(t, relay, c)
	})

	// dialTLS connects over implicit TLS, sending a PROXY protocol header
	// first when proxied is set.
	dialTLS := func(t *testing.T, addr string, proxied bool) *unitTestClient {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if proxied {
			header := &proxyproto.Header{
				Version:           1,
				Command:           proxyproto.PROXY,
				TransportProtocol: proxyproto.TCPv4,
				SourceAddr:        &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 40000},
				DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 465},
			}
			if _, err := header.WriteTo(conn); err != nil {
				t.Fatalf("PROXY header: %v", err)
			}
		}
		tc := tls.Client(conn, clientTLS)
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		c := &unitTestClient{t: t, conn: tc, r: bufio.NewReader(tc)}
		c.expect("", "220")
		return c
	}

	t.Run("implicit TLS", func(t *testing.T) {
		setForTest(t, &PreSessionTimeout, 300*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{
			commandTimeout: 3 * time.Second,
			wrap:           func(l net.Listener) net.Listener { return tls.NewListener(l, serverTLS) },
		})
		c := dialTLS(t, relay.addr, false)
		c.expect("EHLO client.example.org", "250")
		talk(t, relay, c)
	})

	t.Run("PROXY protocol and implicit TLS", func(t *testing.T) {
		setForTest(t, &PreSessionTimeout, 300*time.Millisecond)
		relay := serveTimeoutRelay(t, timeoutRelayOptions{
			commandTimeout: 3 * time.Second,
			wrap: func(l net.Listener) net.Listener {
				return tls.NewListener(buildProxyListener(l, []string{"127.0.0.1"}), serverTLS)
			},
		})
		c := dialTLS(t, relay.addr, true)
		c.expect("EHLO client.example.org", "250")
		talk(t, relay, c)
	})
}

// The bound can fire while NewSession runs the checks that wait on DNS
// (DNSBL, reverse DNS, a reputation whitelist host), seconds in all. No
// session may open then: NewSession refuses it as closed before it opened,
// logged at Info, before anything touches the socket. It used to set the
// socket's deadline first, fail on the closed socket and log an internal
// error, at ERROR, which a client could provoke at will by greeting just
// before the bound. The test holds NewSession where those checks begin, at its
// "Client connected" line, until the client has seen the bound close the
// socket: the bound counts a socket before it closes it, so a NewSession let
// go on the count could still find the socket open.
func TestAudit_PreSessionBoundFiringDuringTheGreetingOpensNoSession(t *testing.T) {
	setForTest(t, &PreSessionTimeout, 600*time.Millisecond)
	logs := newHeldLog("Client connected")
	relay := serveTimeoutRelay(t, timeoutRelayOptions{
		commandTimeout: 3 * time.Second,
		setup:          func(be *Backend) { be.Logger = slog.New(logs) },
	})
	t.Cleanup(logs.letGo) // before the relay's shutdown waits for NewSession

	c := dialUnitTestClient(t, relay.addr)
	c.write("EHLO client.example.org\r\n")
	select {
	case <-logs.held:
	case <-time.After(5 * time.Second):
		t.Fatal(`NewSession never logged "Client connected"`)
	}
	expectClosed(t, c, "the pre-session bound (NewSession held)")
	if n := relay.limiter.ClosedBeforeSession(); n != 1 {
		t.Fatalf("ClosedBeforeSession = %d, want 1: the pre-session bound did not close the socket", n)
	}
	logs.letGo()
	waitFor(t, "NewSession to return", func() bool { return relay.be.ActiveSessionCount.Load() == 0 })

	if !logs.logged("Connection closed before its session opened") {
		t.Error("NewSession did not refuse the session as closed before it opened")
	}
	for _, msg := range logs.atLeast(slog.LevelError) {
		t.Errorf("logged at ERROR: %q", msg)
	}
	relay.expectSockets(t, 0)
}

// heldLog is a slog.Handler that records every line, and holds the goroutine
// that first logs the line named hold until letGo ("" holds none).
type heldLog struct {
	hold      string
	held      chan struct{} // closed when the line is logged
	release   chan struct{}
	holdOnce  sync.Once
	letGoOnce sync.Once

	mu    sync.Mutex
	lines []slog.Record
}

func newHeldLog(hold string) *heldLog {
	return &heldLog{hold: hold, held: make(chan struct{}), release: make(chan struct{})}
}

func (h *heldLog) letGo() { h.letGoOnce.Do(func() { close(h.release) }) }

func (h *heldLog) Enabled(context.Context, slog.Level) bool { return true }

func (h *heldLog) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.lines = append(h.lines, r.Clone())
	h.mu.Unlock()
	if h.hold != "" && r.Message == h.hold {
		first := false
		h.holdOnce.Do(func() {
			first = true
			close(h.held)
		})
		if first {
			<-h.release
		}
	}
	return nil
}

func (h *heldLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *heldLog) WithGroup(string) slog.Handler      { return h }

// logged reports whether a line with this message was logged.
func (h *heldLog) logged(msg string) bool { return h.count(msg) > 0 }

// count returns how many lines with this message were logged.
func (h *heldLog) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.lines {
		if r.Message == msg {
			n++
		}
	}
	return n
}

// atLeast returns the messages of the lines logged at level or above.
func (h *heldLog) atLeast(level slog.Level) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var msgs []string
	for _, r := range h.lines {
		if r.Level >= level {
			msgs = append(msgs, r.Message)
		}
	}
	return msgs
}

// ApplyTimeouts is how runSMTPServerInstance configures go-smtp: the command
// timeout from timeout_seconds, and the body's own budgets.
func TestAudit_ApplyTimeoutsHandsGoSMTPTheBodyBudgets(t *testing.T) {
	srv := gosmtp.NewServer(nil)
	ApplyTimeouts(srv, 10*time.Second)
	if srv.ReadTimeout != 10*time.Second || srv.WriteTimeout != 10*time.Second {
		t.Errorf("ReadTimeout %v, WriteTimeout %v, want timeout_seconds (10s) for both", srv.ReadTimeout, srv.WriteTimeout)
	}
	if srv.DataReadTimeout != DataBlockTimeout {
		t.Errorf("DataReadTimeout %v, want DataBlockTimeout (%v): each wait inside a body", srv.DataReadTimeout, DataBlockTimeout)
	}
	if srv.DataTimeout != DataPhaseBudget {
		t.Errorf("DataTimeout %v, want DataPhaseBudget (%v): a whole DATA body", srv.DataTimeout, DataPhaseBudget)
	}
}

// The defaults are stated in the "Session timeouts" block, in CLAUDE.md and in
// docs/security-audit-todo.md: changing one is a decision those have to
// follow.
func TestAudit_TimeoutDefaultsAreTheDocumentedOnes(t *testing.T) {
	for _, d := range []struct {
		name      string
		got, want time.Duration
	}{
		{"SessionDeadline", SessionDeadline, 30 * time.Minute},
		{"DataPhaseBudget", DataPhaseBudget, 10 * time.Minute},
		{"DataBlockTimeout", DataBlockTimeout, 3 * time.Minute},
		{"PreSessionTimeout", PreSessionTimeout, 10 * time.Minute},
	} {
		if d.got != d.want {
			t.Errorf("%s = %v, want %v, as documented", d.name, d.got, d.want)
		}
	}
}
