package smtp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gosmtp "github.com/migadu/go-smtp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/metrics"
)

// PR #29 review: go-smtp v1.0.3 calls NewSession for a repeated HELO/EHLO with
// the connection's session still installed (Conn.Session). Returning that
// session keeps it (go-smtp calls Reset, not Logout); a refusal leaves it
// installed, with its transaction, and go-smtp answers MAIL and RCPT on it as
// before. NewSession logged it out first, as the old fork had done before
// calling NewSession, and only then ran the connect-stage checks. Refused there
// (here by the connections limit), the greeting left a logged-out session in
// place: the connection slot, the ActiveSessionsWg slot and the active-session
// count given back while the connection went on, MAIL and RCPT still 250. On
// success the greeting took a second slot and was charged as a second
// connection. A repeated greeting now keeps the session and costs nothing.
func TestAudit_RepeatedGreetingKeepsTheSession(t *testing.T) {
	url, bodies := deliveredBodies(t)
	be := greetingTestBackend(t, url) // one connection slot per address
	be.RateLimiter = rateLimiterFromTOML(t, oneDimensionTOML(`["IP"]`, 1, "connections"))
	be.Metrics = metrics.New("test_" + generateTraceID())
	relay := serveGreetingRelay(t, be, nil)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250")
	relay.expectHeld(t, "after the first EHLO", 1)

	if got := sendCommand(c, "EHLO second.example.org"); !strings.HasPrefix(got, "250") {
		t.Errorf("second EHLO on the connection: got %q, want 250 (the session is kept; nothing is charged again)", got)
	}
	relay.expectHeld(t, "after the second EHLO", 1)
	wgDone := waitGroupDone(be.ActiveSessionsWg)
	expectPending(t, wgDone, "after the second EHLO")
	relay.expectSessions(t, "AA") // the second greeting got the first one's session back
	// It returned before the connection's own work: not counted as a connection.
	if got := testutil.ToFloat64(be.Metrics.SMTPConnectionsTotal.WithLabelValues(be.ServerConfig.Name, be.ServerConfig.Type)); got != 1 {
		t.Errorf("connections_total after the second EHLO: got %v, want 1 (a repeated greeting is not a new connection)", got)
	}

	sendGreetingTestMessage(t, c)
	if got := bodies(); len(got) != 1 || !strings.Contains(got[0], "Received: from second.example.org (127.0.0.1)") {
		t.Errorf("delivered: %q, want one message received from second.example.org", got)
	}
	relay.expectHeld(t, "after the message", 1)
	expectPending(t, wgDone, "after the message")

	c.expect("QUIT", "221")
	relay.expectReleased(t, wgDone)
}

// The session answers to the latest greeting's name, and a new name is checked
// where the first one is, at MAIL FROM: a repeated greeting that keeps the
// session must not keep the name recorded under the previous one.
func TestAudit_RepeatedGreetingRenamesTheSession(t *testing.T) {
	url, bodies := deliveredBodies(t)
	relay := serveGreetingRelay(t, greetingTestBackend(t, url), nil)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250")
	c.expect("MAIL FROM:<sender@example.org>", "250") // checks and records first.example.org
	c.expect("EHLO second.example.org", "250")        // also ends that transaction
	sendGreetingTestMessage(t, c)
	if got := bodies(); len(got) != 1 || !strings.Contains(got[0], "Received: from second.example.org (127.0.0.1)") {
		t.Errorf("delivered: %q, want one message received from second.example.org", got)
	}

	// A name the relay refuses on a first greeting is refused here too.
	c.expect("EHLO localhost", "250")
	c.expect("MAIL FROM:<sender@example.org>", "550")
	c.expect("EHLO third.example.org", "250")
	c.expect("MAIL FROM:<sender@example.org>", "250")
	relay.expectSessions(t, "AAAA")
}

func TestAuthenticatedRepeatedGreetingUpdatesReceivedHostname(t *testing.T) {
	const sender = "sender@example.org"
	serverTLS, clientTLS := greetingTLS(t)
	url, bodies := deliveredBodies(t)
	be := greetingTestBackend(t, url)
	be.ServerConfig.Auth.Required = true
	be.Authenticator = &masterAuthenticator{login: sender, identity: sender, allowed: []string{sender}}
	relay := serveGreetingRelay(t, be, serverTLS)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250")
	startTLS(c, clientTLS)
	c.expect("EHLO first.example.org", "250")
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00" + sender + "\x00test-password"))
	c.expect("AUTH PLAIN "+credentials, "235")
	c.expect("MAIL FROM:<"+sender+">", "250")
	c.expect("EHLO second.example.org", "250")
	sendGreetingTestMessage(t, c)
	relay.expectSessions(t, "AB")
	if got := bodies(); len(got) != 1 || !strings.Contains(got[0], "Received: from second.example.org (127.0.0.1)") {
		t.Errorf("delivered: %q, want one message received from second.example.org", got)
	}
}

// A repeated greeting does not restart the connection's budgets: the session
// deadline (SessionDeadline) and the age of the connection slot, which the
// reaper holds against max_connection_duration. Otherwise a client could keep
// a connection, and its slot, for as long as it liked by greeting again.
func TestAudit_RepeatedGreetingDoesNotExtendTheConnection(t *testing.T) {
	t.Run("session deadline", func(t *testing.T) {
		url, _ := deliveredBodies(t)
		relay := serveGreetingRelay(t, greetingTestBackend(t, url), nil)

		c := dialUnitTestClient(t, relay.addr)
		c.expect("EHLO first.example.org", "250")
		relay.session(t, 0).sessionDeadline.Store(time.Now().Add(-time.Second).UnixNano()) // spent
		c.expect("EHLO second.example.org", "250")
		if got := sendCommand(c, "MAIL FROM:<sender@example.org>"); !strings.HasPrefix(got, "451") {
			t.Errorf("MAIL FROM after the session deadline and a second EHLO: got %q, want 451 (the greeting must not buy a new deadline)", got)
		}
		relay.expectSessions(t, "AA")
	})

	t.Run("connection slot age", func(t *testing.T) {
		url, _ := deliveredBodies(t)
		be := greetingTestBackend(t, url)
		// max_connection_duration 100ms; the reaper is run by hand below.
		be.ConnTracker = NewConnectionTracker(0, 1, 100*time.Millisecond, nil)
		relay := serveGreetingRelay(t, be, nil)

		c := dialUnitTestClient(t, relay.addr)
		c.expect("EHLO first.example.org", "250")
		lease := relay.session(t, 0).connLease
		time.Sleep(150 * time.Millisecond)
		c.expect("EHLO second.example.org", "250")

		if got := relay.session(t, len(relay.returned())-1).connLease; got != lease {
			t.Errorf("the second EHLO left the session a new connection slot (%p, was %p)", got, lease)
		}
		if reaped := be.ConnTracker.reapExpired(); reaped != 1 {
			t.Errorf("reaper took %d slots, want 1: the connection's slot dates from its first greeting, 150ms ago", reaped)
		}
	})
}

// A repeated greeting that NewSession refuses changes nothing: go-smtp keeps
// the session installed, with its transaction, and the old greeting. Shutdown
// is the one check NewSession applies to a repeated greeting (the others are
// about the connection, which has passed them).
func TestAudit_RefusedRepeatedGreetingLeavesTheSessionAlone(t *testing.T) {
	url, bodies := deliveredBodies(t)
	be := greetingTestBackend(t, url)
	relay := serveGreetingRelay(t, be, nil)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250")
	c.expect("MAIL FROM:<sender@example.org>", "250")
	c.expect("RCPT TO:<rcpt@example.net>", "250")

	close(be.ShutdownChan)
	c.expect("EHLO second.example.org", "421")
	relay.expectHeld(t, "after the refused EHLO", 1)
	wgDone := waitGroupDone(be.ActiveSessionsWg)
	expectPending(t, wgDone, "after the refused EHLO")
	session := relay.session(t, 0)
	if err := session.ctx.Err(); err != nil {
		t.Errorf("the refused EHLO logged the session out (context: %v)", err)
	}

	// The transaction survived: DATA follows the RCPT above.
	c.expect("DATA", "354")
	c.expect(greetingTestMessage+"\r\n.", "250")
	if got := bodies(); len(got) != 1 || !strings.Contains(got[0], "Received: from first.example.org (127.0.0.1)") {
		t.Errorf("delivered: %q, want one message received from first.example.org, the greeting that stands", got)
	}
	relay.expectHeld(t, "after the message", 1)
	expectPending(t, wgDone, "after the message")
	relay.expectSessions(t, "A")

	c.expect("QUIT", "221")
	relay.expectReleased(t, wgDone)
	if session.ctx.Err() == nil {
		t.Error("QUIT did not log the session out")
	}
}

// NewSession never logs out the session it finds on the connection: go-smtp
// logs it out once it has installed a replacement, and keeps it when the
// greeting is refused. Every session this backend makes is a *Session, which a
// repeated greeting keeps; this pins the rule for any other session, which
// NewSession replaces with a new one.
func TestAudit_RepeatedGreetingLeavesAnotherSessionToGoSMTP(t *testing.T) {
	t.Run("replaced", func(t *testing.T) {
		url, bodies := deliveredBodies(t)
		be := greetingTestBackend(t, url)
		other := &otherSession{}
		addr := serveGreeting(t, &otherSessionFirst{be: be, first: other}, nil)

		c := dialUnitTestClient(t, addr)
		c.expect("EHLO first.example.org", "250")
		c.expect("EHLO second.example.org", "250")
		if n := other.logouts.Load(); n != 1 {
			t.Errorf("the replaced session was logged out %d times, want once (by go-smtp)", n)
		}
		sendGreetingTestMessage(t, c)
		if got := bodies(); len(got) != 1 {
			t.Errorf("delivered %d messages, want 1 (by the new session)", len(got))
		}
		c.expect("QUIT", "221")
		if n := other.logouts.Load(); n != 1 {
			t.Errorf("after QUIT the replaced session has been logged out %d times, want once", n)
		}
	})

	t.Run("refused", func(t *testing.T) {
		be := greetingTestBackend(t, "http://127.0.0.1:1/unused")
		// Another connection from this address holds the one slot the tracker
		// allows, so NewSession refuses a new session.
		held, err := be.ConnTracker.Acquire("127.0.0.1")
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		t.Cleanup(held.Release)
		other := &otherSession{}
		addr := serveGreeting(t, &otherSessionFirst{be: be, first: other}, nil)

		c := dialUnitTestClient(t, addr)
		c.expect("EHLO first.example.org", "250")
		c.expect("EHLO second.example.org", "421")
		if n := other.logouts.Load(); n != 0 {
			t.Errorf("the refused greeting logged the installed session out (%d times); go-smtp keeps it installed", n)
		}
		c.expect("MAIL FROM:<sender@example.org>", "250") // answered by the session that stayed
		c.expect("QUIT", "221")
		waitFor(t, "QUIT to log the session out", func() bool { return other.logouts.Load() >= 1 })
		if n := other.logouts.Load(); n != 1 {
			t.Errorf("logged out %d times, want once", n)
		}
	})
}

// STARTTLS in go-smtp v1.0.3 logs the session out and forgets the greeting, so
// the EHLO that has to follow finds no session and NewSession makes a new one,
// with a slot of its own. The connection holds one slot and one active session
// throughout, the old session is logged out once, and a repeated EHLO over TLS
// keeps the new session.
func TestAudit_STARTTLSHandsTheConnectionToANewSession(t *testing.T) {
	serverTLS, clientTLS := greetingTLS(t)
	url, bodies := deliveredBodies(t)
	be := greetingTestBackend(t, url) // one connection slot per address
	relay := serveGreetingRelay(t, be, serverTLS)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250")
	c.expect("EHLO first.example.org", "250")
	relay.expectHeld(t, "before STARTTLS", 1)
	startTLS(c, clientTLS)
	c.expect("EHLO second.example.org", "250")
	relay.expectHeld(t, "after STARTTLS and EHLO", 1)
	if err := relay.session(t, 0).ctx.Err(); err == nil {
		t.Error("the plaintext session was not logged out at STARTTLS")
	}
	c.expect("EHLO third.example.org", "250")
	relay.expectHeld(t, "after a second EHLO over TLS", 1)
	relay.expectSessions(t, "AABB")

	wgDone := waitGroupDone(be.ActiveSessionsWg)
	expectPending(t, wgDone, "over TLS")
	sendGreetingTestMessage(t, c)
	if got := bodies(); len(got) != 1 || !strings.Contains(got[0], "Received: from third.example.org (127.0.0.1)\r\n\tby test.example.com with ESMTPS") {
		t.Errorf("delivered: %q, want one message received over TLS from third.example.org", got)
	}

	c.expect("QUIT", "221")
	relay.expectReleased(t, wgDone)
	if err := relay.session(t, 2).ctx.Err(); err == nil {
		t.Error("QUIT did not log the TLS session out")
	}
}

// A dimension with unit = "connections" is charged when a greeting opens a
// session: a connection's first greeting and the one after STARTTLS, where
// go-smtp has logged the session out. A repeated greeting keeps its session
// and is not charged; it used to be, so a client greeting twice spent two.
func TestAudit_ConnectionsUnitIsChargedPerSessionNotPerGreeting(t *testing.T) {
	serverTLS, clientTLS := greetingTLS(t)
	be := greetingTestBackend(t, "http://127.0.0.1:1/unused")
	be.ConnTracker = nil // only the rate limit can refuse here
	be.RateLimiter = rateLimiterFromTOML(t, oneDimensionTOML(`["IP"]`, 2, "connections"))
	relay := serveGreetingRelay(t, be, serverTLS)

	c := dialUnitTestClient(t, relay.addr)
	c.expect("EHLO first.example.org", "250") // charged: 1 of 2
	c.expect("EHLO first.example.org", "250") // kept, not charged
	c.expect("HELO first.example.org", "250") // kept, not charged
	startTLS(c, clientTLS)
	c.expect("EHLO first.example.org", "250") // a new session: 2 of 2
	c.expect("EHLO first.example.org", "250") // kept, not charged

	c2 := dialUnitTestClient(t, relay.addr)
	if got := c2.expect("EHLO other.example.org", "421"); !strings.Contains(got, "rate limit") {
		t.Errorf("third session from the address: got %q, want the rate-limit refusal", got)
	}
}

// greetingRelay serves a Backend and records every session its NewSession
// returned, in order: a greeting that kept its session records it again.
type greetingRelay struct {
	be   *Backend
	addr string

	mu       sync.Mutex
	sessions []gosmtp.Session
}

func (r *greetingRelay) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	s, err := r.be.NewSession(c)
	if err == nil {
		r.mu.Lock()
		r.sessions = append(r.sessions, s)
		r.mu.Unlock()
	}
	return s, err
}

func (r *greetingRelay) returned() []gosmtp.Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sessions)
}

// session returns the i-th session NewSession returned.
func (r *greetingRelay) session(t *testing.T, i int) *Session {
	t.Helper()
	got := r.returned()
	if i >= len(got) {
		t.Fatalf("NewSession has returned %d sessions, want at least %d", len(got), i+1)
	}
	s, ok := got[i].(*Session)
	if !ok {
		t.Fatalf("NewSession returned a %T", got[i])
	}
	return s
}

// expectSessions compares the sessions NewSession returned with want, one
// letter per session in order of first appearance: "AAB" is a session kept by
// a second greeting, then a new one.
func (r *greetingRelay) expectSessions(t *testing.T, want string) {
	t.Helper()
	var got strings.Builder
	var seen []gosmtp.Session
	for _, s := range r.returned() {
		i := slices.Index(seen, s)
		if i < 0 {
			i, seen = len(seen), append(seen, s)
		}
		got.WriteByte(byte('A' + i))
	}
	if got.String() != want {
		t.Errorf("sessions returned by NewSession: %q, want %q (a repeated letter is a session kept by a repeated greeting)", got.String(), want)
	}
}

// expectHeld checks what the relay holds for the test client's address: its
// connection slots and the active-session count.
func (r *greetingRelay) expectHeld(t *testing.T, when string, want int) {
	t.Helper()
	if got := r.be.ConnTracker.GetCountForIP("127.0.0.1"); got != want {
		t.Errorf("%s: connection slots held for 127.0.0.1 = %d, want %d", when, got, want)
	}
	if got := r.be.ActiveSessionCount.Load(); got != int64(want) {
		t.Errorf("%s: active sessions = %d, want %d", when, got, want)
	}
}

// expectReleased waits for the connection's slot, its active-session count
// and its ActiveSessionsWg slot to be given back, as Logout does once go-smtp
// ends the connection.
func (r *greetingRelay) expectReleased(t *testing.T, wgDone <-chan struct{}) {
	t.Helper()
	waitFor(t, "the connection's slot and active session to be released", func() bool {
		return r.be.ConnTracker.GetCountForIP("127.0.0.1") == 0 && r.be.ActiveSessionCount.Load() == 0
	})
	select {
	case <-wgDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ActiveSessionsWg still waits for the connection after QUIT")
	}
	r.expectHeld(t, "after QUIT", 0) // not below zero: nothing was given back twice
}

// greetingTestBackend is a relay (HELO names checked, as on an MX) that
// delivers to deliveryURL and allows one connection slot per address.
func greetingTestBackend(t *testing.T, deliveryURL string) *Backend {
	t.Helper()
	be := createTestBackendWithURL(t, deliveryURL)
	be.ConnTracker = NewConnectionTracker(0, 1, 0, nil)
	return be
}

// serveGreetingRelay serves be through a greetingRelay on 127.0.0.1, offering
// STARTTLS when tlsConfig is set.
func serveGreetingRelay(t *testing.T, be *Backend, tlsConfig *tls.Config) *greetingRelay {
	t.Helper()
	relay := &greetingRelay{be: be}
	relay.addr = serveGreeting(t, relay, tlsConfig)
	return relay
}

// serveGreeting serves backend on 127.0.0.1 until the test ends and returns
// its address.
func serveGreeting(t *testing.T, backend gosmtp.Backend, tlsConfig *tls.Config) string {
	t.Helper()
	srv := gosmtp.NewServer(backend)
	srv.Domain = "test.example.com"
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	srv.TLSConfig = tlsConfig
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// otherSession is a session of a type this backend does not make.
type otherSession struct{ logouts atomic.Int32 }

func (s *otherSession) Reset()                                                  {}
func (s *otherSession) Logout() error                                           { s.logouts.Add(1); return nil }
func (s *otherSession) Mail(context.Context, string, *gosmtp.MailOptions) error { return nil }
func (s *otherSession) Rcpt(context.Context, string, *gosmtp.RcptOptions) error { return nil }
func (s *otherSession) Data(_ context.Context, r io.Reader) error {
	_, err := io.Copy(io.Discard, r)
	return err
}

// otherSessionFirst answers a connection's first greeting with first and
// leaves later ones to be.
type otherSessionFirst struct {
	be    *Backend
	first *otherSession
}

func (o *otherSessionFirst) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	if c.Session() == nil {
		return o.first, nil
	}
	return o.be.NewSession(c)
}

// deliveredBodies serves, until the test ends, a delivery backend that accepts
// every request, and returns its URL and the messages delivered so far.
func deliveredBodies(t *testing.T) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(bodies)
	}
}

const greetingTestMessage = "From: sender@example.org\r\n" +
	"To: rcpt@example.net\r\n" +
	"Date: Mon, 23 Jun 2015 11:40:36 -0400\r\n" +
	"Message-ID: <greeting@example.org>\r\n" +
	"Subject: greeting\r\n" +
	"\r\n" +
	"body"

// sendGreetingTestMessage runs one transaction, every step of which must
// succeed.
func sendGreetingTestMessage(t *testing.T, c *unitTestClient) {
	t.Helper()
	c.expect("MAIL FROM:<sender@example.org>", "250")
	c.expect("RCPT TO:<rcpt@example.net>", "250")
	c.expect("DATA", "354")
	c.expect(greetingTestMessage+"\r\n.", "250")
}

// sendCommand sends cmd and returns the last line of the reply, without
// judging it.
func sendCommand(c *unitTestClient, cmd string) string {
	c.t.Helper()
	if _, err := c.conn.Write([]byte(cmd + "\r\n")); err != nil {
		c.t.Fatalf("write %q: %v", cmd, err)
	}
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("reply to %q: %v", cmd, err)
		}
		if len(line) < 4 || line[3] != '-' {
			return strings.TrimSpace(line)
		}
	}
}

// startTLS sends STARTTLS and goes on over TLS.
func startTLS(c *unitTestClient, config *tls.Config) {
	c.t.Helper()
	c.expect("STARTTLS", "220")
	tc := tls.Client(c.conn, config)
	if err := tc.Handshake(); err != nil {
		c.t.Fatalf("TLS handshake: %v", err)
	}
	c.conn, c.r = tc, bufio.NewReader(tc)
}

// greetingTLS returns a server config with a new self-signed certificate for
// test.example.com, and a client config that trusts it.
func greetingTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{RootCAs: roots, ServerName: "test.example.com"}
}

// waitGroupDone returns a channel closed once wg's counter is zero. Call it
// only when no further Add can come: a Wait woken at zero must return before
// the next Add.
func waitGroupDone(wg *sync.WaitGroup) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	return done
}

// expectPending fails the test if done is closed: a session's ActiveSessionsWg
// slot was given back while its connection is open, so graceful shutdown would
// no longer wait for it.
func expectPending(t *testing.T, done <-chan struct{}, when string) {
	t.Helper()
	select {
	case <-done:
		t.Errorf("%s: ActiveSessionsWg is done while the connection is open", when)
	case <-time.After(50 * time.Millisecond):
	}
}

// waitFor polls cond for up to 5 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
