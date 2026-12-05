package smtp

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// AcceptLimiter is a net.Listener wrapper that bounds the number of open
// sockets, in total and per peer IP, at the moment a connection is accepted,
// and how long a socket may stay open before a session opens on it.
//
// It exists because every other limit in this package is applied in
// Backend.NewSession, which go-smtp calls when the client sends EHLO/HELO. A
// client that connects and never greets - or keeps the connection alive with
// NOOP, which go-smtp answers without a session - is invisible to
// ConnectionTracker, DistributedTracker and RateLimiter, and could hold sockets
// up to the process's file-descriptor limit. This counts the socket itself.
//
// A slot is tied to the returned net.Conn and released exactly once, when that
// connection is closed, so the count cannot drift from the number of sockets
// actually open. There is deliberately no reaper: a slot is never given back
// while its socket is open. What closes a socket kept busy with commands that
// start no message body is a time bound: until a session opens on it,
// PreSessionTimeout, enforced here (the socket is closed without a reply);
// after that, the session deadline, which go-smtp enforces. That deadline
// does not close the socket of a client that starts message bodies which are
// refused or fail, one more often than every DataPhaseBudget, as each moves
// it that far ahead: only the rate limits at MAIL and RCPT and
// max_connections_per_ip bound such a client (open: A8 in
// docs/security-audit-todo.md). NewSession reports the session through
// openSessionOn once every check that may refuse the greeting has passed, so
// a refused greeting leaves the bound running.
// go-smtp v1.0.3 offers no hook of its own for this: nothing runs per
// connection before the first greeting calls NewSession, and the session
// deadline can only be set on a Conn that NewSession is given.
//
// It must wrap the raw TCP listener, underneath any PROXY-protocol or TLS
// listener: it keys on the TCP peer address. With PROXY protocol that peer is
// the load balancer, so pass the trusted proxy networks as perIPExempt - they
// are still counted against the total.
type AcceptLimiter struct {
	net.Listener

	maxTotal    int // 0 = unlimited
	maxPerIP    int // 0 = unlimited
	perIPExempt []*net.IPNet
	preSession  time.Duration // PreSessionTimeout when the limiter was made; 0 = unbounded
	logger      *slog.Logger

	mu    sync.Mutex
	total int
	perIP map[string]int

	refused        atomic.Uint64
	lastRefusalLog atomic.Int64 // unix seconds of the last refusal log line

	closedBeforeSession atomic.Uint64
	lastPreSessionLog   atomic.Int64 // unix seconds of the last pre-session close log line
}

// NewAcceptLimiter wraps l. maxTotal and maxPerIP of 0 disable the respective
// limit. Peers inside perIPExempt are not subject to maxPerIP. Every accepted
// socket is closed if no session opens on it within PreSessionTimeout, as it
// is set now.
func NewAcceptLimiter(l net.Listener, maxTotal, maxPerIP int, perIPExempt []*net.IPNet, logger *slog.Logger) *AcceptLimiter {
	return &AcceptLimiter{
		Listener:    l,
		maxTotal:    maxTotal,
		maxPerIP:    maxPerIP,
		perIPExempt: perIPExempt,
		preSession:  PreSessionTimeout,
		logger:      logger,
		perIP:       make(map[string]int),
	}
}

// Accept returns the next connection that fits within the limits. Connections
// over a limit are closed immediately and never reach the SMTP server: nothing
// is written to them, because on an implicit-TLS port a plaintext reply would
// be garbage, and a sending MTA treats a dropped connection as a temporary
// failure either way.
func (l *AcceptLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		ip := peerIP(c.RemoteAddr())
		countPerIP := l.maxPerIP > 0 && !l.exempt(ip)

		// The per-IP count keys on the canonical address (acceptKey); the
		// exemption above and the log line use the address as received.
		key := acceptKey(ip)
		reason := l.acquire(key, countPerIP)
		if reason != "" {
			refused := l.refused.Add(1)
			// At most one line a second: this path runs once per refused
			// socket, which under the flood it exists for is as fast as the
			// peer can connect.
			if l.logger != nil {
				now := time.Now().Unix()
				if last := l.lastRefusalLog.Load(); now != last && l.lastRefusalLog.CompareAndSwap(last, now) {
					l.logger.Info("Refusing connection at accept - connection limit reached",
						"remote_addr", ip, "reason", reason, "refused_total", refused)
				}
			}
			_ = c.Close()
			continue
		}

		lc := &limitedConn{Conn: c, limiter: l, ip: key, countedPerIP: countPerIP}
		if l.preSession > 0 {
			lc.mu.Lock()
			lc.preSession = time.AfterFunc(l.preSession, lc.closeBeforeSession)
			lc.mu.Unlock()
		}
		return lc, nil
	}
}

// acquire takes a slot, returning "" on success or the limit that refused it.
func (l *AcceptLimiter) acquire(ip string, countPerIP bool) string {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxTotal > 0 && l.total >= l.maxTotal {
		return "max_connections"
	}
	if countPerIP && l.perIP[ip] >= l.maxPerIP {
		return "max_connections_per_ip"
	}
	l.total++
	if countPerIP {
		l.perIP[ip]++
	}
	return ""
}

func (l *AcceptLimiter) release(ip string, countedPerIP bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.total--
	if countedPerIP {
		if l.perIP[ip] <= 1 {
			delete(l.perIP, ip)
		} else {
			l.perIP[ip]--
		}
	}
}

func (l *AcceptLimiter) exempt(ip string) bool {
	if len(l.perIPExempt) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range l.perIPExempt {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// Counts returns the number of open sockets and the number of distinct peer
// IPs currently counted against the per-IP limit.
func (l *AcceptLimiter) Counts() (total int, uniqueIPs int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total, len(l.perIP)
}

// Refused returns how many connections have been closed at accept.
func (l *AcceptLimiter) Refused() uint64 {
	return l.refused.Load()
}

// ClosedBeforeSession returns how many sockets have been closed because no
// session opened on them within the pre-session bound.
func (l *AcceptLimiter) ClosedBeforeSession() uint64 {
	return l.closedBeforeSession.Load()
}

// noteClosedBeforeSession counts and logs a socket closed by the pre-session
// bound, at most one line a second: a peer can open such sockets as fast as
// it can connect.
func (l *AcceptLimiter) noteClosedBeforeSession(ip string) {
	closed := l.closedBeforeSession.Add(1)
	if l.logger == nil {
		return
	}
	now := time.Now().Unix()
	if last := l.lastPreSessionLog.Load(); now != last && l.lastPreSessionLog.CompareAndSwap(last, now) {
		l.logger.Info("Closing connection - no session opened on it within the pre-session timeout",
			"remote_addr", ip, "pre_session_timeout", l.preSession, "closed_total", closed)
	}
}

// acceptKey is the per-IP counting key for a peer address: the address itself
// (canonicalIP), so a 4-in-6 peer shares its IPv4 budget. IPv6 is not pooled
// by /64: large senders run many hosts inside one, and a per-/64 count closed
// their sockets at accept. A host rotating through the addresses of its /64
// gets a slot per address and is bounded by maxTotal (max_connections).
func acceptKey(ip string) string { return canonicalIP(ip) }

// peerIP extracts the bare IP from a peer address.
func peerIP(addr net.Addr) string {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

// limitedConn releases its AcceptLimiter slot when closed - once, however many
// times Close is called (go-smtp and the TLS / PROXY wrappers above may each
// close the connection). Until a session opens on it (openSession), its
// pre-session timer may close it.
type limitedConn struct {
	net.Conn
	limiter      *AcceptLimiter
	ip           string
	countedPerIP bool
	once         sync.Once

	mu          sync.Mutex
	preSession  *time.Timer // pending pre-session bound; nil once it no longer applies
	opened      bool        // a session opened on this socket
	timedOut    bool        // the pre-session bound closed it
	closeCalled bool
}

func (c *limitedConn) Close() error {
	c.mu.Lock()
	c.closeCalled = true
	if c.preSession != nil {
		c.preSession.Stop()
		c.preSession = nil
	}
	c.mu.Unlock()
	err := c.Conn.Close()
	c.once.Do(func() { c.limiter.release(c.ip, c.countedPerIP) })
	return err
}

// openSession records that a session opened on the socket, which ends the
// pre-session bound for good: a later session on the same connection (after
// STARTTLS) finds it opened. It reports false if the bound has already closed
// the socket.
func (c *limitedConn) openSession() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timedOut {
		return false
	}
	c.opened = true
	if c.preSession != nil {
		c.preSession.Stop()
		c.preSession = nil
	}
	return true
}

// closeBeforeSession is the pre-session timer: it closes the socket unless a
// session has opened on it or it is being closed already. It and openSession
// decide under one lock, so a socket either gets a session or is closed by the
// bound, never both.
func (c *limitedConn) closeBeforeSession() {
	c.mu.Lock()
	if c.opened || c.closeCalled {
		c.mu.Unlock()
		return
	}
	c.timedOut = true
	c.preSession = nil
	c.mu.Unlock()
	c.limiter.noteClosedBeforeSession(c.ip)
	_ = c.Close()
}

// sessionOpener is the AcceptLimiter's connection, as openSessionOn finds it.
type sessionOpener interface {
	openSession() bool
}

// openSessionOn tells the AcceptLimiter's connection under conn that a session
// opened on it, which ends its pre-session bound. It looks through the
// wrappers the server puts above the limiter: TLS (*tls.Conn, NetConn) and
// PROXY protocol (*proxyproto.Conn, Raw). A connection without a limiter under
// it has no bound to end. It reports false only if the bound has already
// closed the socket: no session can open on it then.
func openSessionOn(conn net.Conn) bool {
	for conn != nil {
		switch c := conn.(type) {
		case sessionOpener:
			return c.openSession()
		case interface{ NetConn() net.Conn }: // *tls.Conn
			conn = c.NetConn()
		case interface{ Raw() net.Conn }: // *proxyproto.Conn
			conn = c.Raw()
		default:
			return true
		}
	}
	return true
}
