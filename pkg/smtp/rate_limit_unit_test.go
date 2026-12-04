package smtp

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	gosmtp "github.com/migadu/go-smtp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/metrics"
)

// PR #29 review, F4: C6 charged a dimension keyed on IP alone at EHLO only, so
// an IP limit counted connections. One connection could send any number of
// messages to any number of recipients under the example config's "per-ip"
// (100 in 60s), and "messages per IP" or "recipients per IP" - the classic
// relay throttles - could not be expressed at all. A dimension now says what
// it counts with `unit`; omitted, it is recipients for TO / TO_DOMAIN keys and
// messages otherwise, so an IP-only dimension counts messages.
//
// The limiters here are decoded from TOML, as the config loader does: unit is
// an operator-facing key, and a mistyped tag would silently fall back to the
// default (the loader only warns about keys it does not know).

// rateLimiterFromTOML builds a limiter from the body of a [server.rate_limit]
// table.
func rateLimiterFromTOML(t *testing.T, src string) *RateLimiter {
	t.Helper()
	var cfg config.RateLimitConfig
	if _, err := toml.Decode(src, &cfg); err != nil {
		t.Fatalf("decode rate_limit: %v", err)
	}
	rl := NewRateLimiter(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(rl.Shutdown)
	return rl
}

// oneDimensionTOML is a [server.rate_limit] body with a single dimension; an
// empty unit leaves the key out.
func oneDimensionTOML(keys string, limit int, unit string) string {
	src := fmt.Sprintf("enabled = true\n[[dimensions]]\nname = \"dim\"\nkeys = %s\nlimit = %d\nwindow_seconds = 60\n", keys, limit)
	if unit != "" {
		src += fmt.Sprintf("unit = %q\n", unit)
	}
	return src
}

// stageNames labels the stages in failure messages.
var stageNames = map[RateLimitStage]string{StageConnect: "connect", StageMail: "MAIL", StageRcpt: "RCPT"}

// sessionAt is the context a session passes at each stage (see NewSession,
// Session.Mail and Session.Rcpt): only the peer address at connect, the sender
// and login from MAIL on, and the one recipient under evaluation at RCPT.
func sessionAt(stage RateLimitStage, ip string) SessionContext {
	ctx := SessionContext{RemoteAddr: ip, Stage: stage}
	if stage >= StageMail {
		ctx.From, ctx.AuthenticatedUser = "sender@example.org", "sender@example.org"
	}
	if stage == StageRcpt {
		ctx.To = []string{"rcpt@example.net"}
	}
	return ctx
}

// A dimension is checked and charged at the one stage its unit names, whatever
// its keys. Each case has a limit of 1 and asks at every stage twice: only the
// second ask at the unit's own stage may be refused.
func TestAudit_RateLimitUnitSelectsTheStage(t *testing.T) {
	for _, tc := range []struct {
		keys string // TOML array
		unit string // "" = key omitted
		want RateLimitStage
	}{
		{`["IP"]`, "", StageMail}, // F4: was the connect stage
		{`["IP"]`, "connections", StageConnect},
		{`["IP"]`, "messages", StageMail},
		{`["IP"]`, "recipients", StageRcpt},
		{`["ip"]`, "Recipients", StageRcpt}, // keys and unit are case-insensitive
		{`["FROM"]`, "", StageMail},
		{`["FROM_DOMAIN"]`, "recipients", StageRcpt},
		{`["IP", "AUTHENTICATED_USER"]`, "", StageMail},
		{`["AUTHENTICATED_USER"]`, "recipients", StageRcpt},
		{`["TO"]`, "", StageRcpt},
		{`["IP", "TO_DOMAIN"]`, "", StageRcpt},
	} {
		t.Run(tc.keys+" unit="+tc.unit, func(t *testing.T) {
			rl := rateLimiterFromTOML(t, oneDimensionTOML(tc.keys, 1, tc.unit))
			for _, stage := range []RateLimitStage{StageConnect, StageMail, StageRcpt} {
				for ask := 1; ask <= 2; ask++ {
					err := rl.CheckRateLimit(sessionAt(stage, "192.0.2.10"))
					if wantRefused := stage == tc.want && ask == 2; (err != nil) != wantRefused {
						t.Errorf("ask %d at %s: err = %v, want refused = %v (charged at %s)",
							ask, stageNames[stage], err, wantRefused, stageNames[tc.want])
					}
				}
			}
		})
	}
}

// An IP dimension charged at MAIL or RCPT is keyed on the peer address alone:
// every sender and recipient from one address shares its budget, and another
// address has its own.
func TestAudit_IPDimensionAtMailAndRcptIsKeyedOnTheAddress(t *testing.T) {
	for _, tc := range []struct {
		unit  string
		stage RateLimitStage
	}{
		{"", StageMail},
		{"recipients", StageRcpt},
	} {
		t.Run(stageNames[tc.stage], func(t *testing.T) {
			rl := rateLimiterFromTOML(t, oneDimensionTOML(`["IP"]`, 3, tc.unit))
			ask := func(ip string, i int) error {
				ctx := SessionContext{RemoteAddr: ip, From: fmt.Sprintf("s%d@example.org", i), Stage: tc.stage}
				if tc.stage == StageRcpt {
					ctx.To = []string{fmt.Sprintf("r%d@example.net", i)}
				}
				return rl.CheckRateLimit(ctx)
			}
			for i := 0; i < 3; i++ {
				if err := ask("192.0.2.10", i); err != nil {
					t.Fatalf("ask %d from 192.0.2.10: %v", i+1, err)
				}
			}
			if ask("192.0.2.10", 3) == nil {
				t.Fatalf("a fourth %s from 192.0.2.10 at a limit of 3 must be refused, whatever its sender and recipient", stageNames[tc.stage])
			}
			if err := ask("192.0.2.11", 4); err != nil {
				t.Fatalf("another address has its own budget: %v", err)
			}
		})
	}
}

// startRateLimitedRelay runs a local-mode relay whose only limits are the
// given [server.rate_limit] body, and returns its address and its backend.
func startRateLimitedRelay(t *testing.T, rateLimit string) (string, *Backend) {
	t.Helper()
	backend := &Backend{
		ServerConfig: &config.ServerConfig{Name: "test-rate-limit-unit", Type: "relay", Hostname: "localhost"},
		GlobalConfig: &config.Config{Local: true},
		RateLimiter:  rateLimiterFromTOML(t, rateLimit),
		// metrics.New registers in the default registry, which panics on a
		// name registered twice: a namespace per relay keeps -count > 1
		// working.
		Metrics:          metrics.New("test_" + generateTraceID()),
		ActiveSessionsWg: &sync.WaitGroup{},
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	srv := gosmtp.NewServer(backend)
	srv.Domain = "localhost"
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), backend
}

// unitTestClient speaks SMTP one command at a time.
type unitTestClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// dialUnitTestClient connects and reads the banner.
func dialUnitTestClient(t *testing.T, addr string) *unitTestClient {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	c := &unitTestClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	c.expect("", "220")
	return c
}

// expect sends cmd (unless empty) and fails the test unless the reply starts
// with code. It returns the reply's last line.
func (c *unitTestClient) expect(cmd, code string) string {
	c.t.Helper()
	if cmd != "" {
		if _, err := c.conn.Write([]byte(cmd + "\r\n")); err != nil {
			c.t.Fatalf("write %q: %v", cmd, err)
		}
	}
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("reply to %q: %v", cmd, err)
		}
		if len(line) >= 4 && line[3] == '-' {
			continue // multi-line reply
		}
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, code) {
			c.t.Fatalf("%q: got %q, want %s", cmd, line, code)
		}
		return line
	}
}

// The same rules through a real session: the IP key is built from the
// session's peer address at MAIL and RCPT as it is at the greeting.
func TestAudit_RateLimitUnitOnTheWire(t *testing.T) {
	t.Run("IP alone counts messages by default", func(t *testing.T) {
		addr, _ := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 2, ""))
		c := dialUnitTestClient(t, addr)
		c.expect("EHLO client.example.org", "250")
		c.expect("MAIL FROM:<a@example.org>", "250")
		c.expect("RSET", "250")
		c.expect("MAIL FROM:<>", "250") // a bounce is a message too
		c.expect("RSET", "250")
		c.expect("MAIL FROM:<c@example.org>", "421") // was 250: the IP limit never saw a message

		// The budget is the address's, not the connection's: greetings are
		// not charged, the next message is still refused.
		c2 := dialUnitTestClient(t, addr)
		c2.expect("EHLO client.example.org", "250")
		c2.expect("MAIL FROM:<d@example.org>", "421")
	})

	t.Run("recipients per IP", func(t *testing.T) {
		addr, _ := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 2, "recipients"))
		c := dialUnitTestClient(t, addr)
		c.expect("EHLO client.example.org", "250")
		c.expect("MAIL FROM:<a@example.org>", "250")
		c.expect("RCPT TO:<r1@example.net>", "250")
		c.expect("RCPT TO:<r2@example.net>", "250")
		c.expect("RCPT TO:<r3@example.net>", "421") // a different recipient: the key is the IP
		c.expect("RSET", "250")
		for i := 0; i < 5; i++ {
			c.expect(fmt.Sprintf("MAIL FROM:<m%d@example.org>", i), "250") // MAIL costs nothing
			c.expect("RSET", "250")
		}
		c.expect("MAIL FROM:<b@example.org>", "250")
		c.expect("RCPT TO:<r4@example.net>", "421")
	})

	t.Run("connections per IP", func(t *testing.T) {
		addr, _ := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 1, "connections"))
		c := dialUnitTestClient(t, addr)
		c.expect("EHLO client.example.org", "250")
		for i := 0; i < 3; i++ {
			c.expect(fmt.Sprintf("MAIL FROM:<m%d@example.org>", i), "250")
			c.expect(fmt.Sprintf("RCPT TO:<r%d@example.net>", i), "250")
			c.expect("RSET", "250")
		}
		c2 := dialUnitTestClient(t, addr)
		c2.expect("EHLO client.example.org", "421")
	})
}

// expectRateLimitRefusals fails the test unless the relay has counted want
// rate-limit refusals: SMTPMessagesRejected under the server's name and type
// and reason "rate_limit", as NewSession counts them.
func expectRateLimitRefusals(t *testing.T, b *Backend, want float64) {
	t.Helper()
	got := testutil.ToFloat64(b.Metrics.SMTPMessagesRejected.WithLabelValues(b.ServerConfig.Name, b.ServerConfig.Type, "rate_limit"))
	if got != want {
		t.Errorf("messages_rejected_total{reason=\"rate_limit\"} = %v, want %v", got, want)
	}
}

// PR #29 review: rate-limit refusals show up in one metric,
// messages_rejected_total with reason "rate_limit", and only NewSession
// counted them. Now that an IP-only dimension counts messages, the example
// config's per-ip refuses at MAIL FROM and would have dropped out of it;
// sender and recipient dimensions were never in it. A refusal is counted the
// same way at every stage.
func TestAudit_RateLimitRefusalsAreCountedAtEveryStage(t *testing.T) {
	t.Run("MAIL FROM: IP alone counts messages by default", func(t *testing.T) {
		addr, b := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 1, ""))
		c := dialUnitTestClient(t, addr)
		c.expect("EHLO client.example.org", "250")
		c.expect("MAIL FROM:<a@example.org>", "250")
		c.expect("RSET", "250")
		expectRateLimitRefusals(t, b, 0)
		c.expect("MAIL FROM:<b@example.org>", "421")
		expectRateLimitRefusals(t, b, 1)
	})

	t.Run("RCPT TO: IP alone with unit recipients", func(t *testing.T) {
		addr, b := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 1, "recipients"))
		c := dialUnitTestClient(t, addr)
		c.expect("EHLO client.example.org", "250")
		c.expect("MAIL FROM:<a@example.org>", "250")
		c.expect("RCPT TO:<r1@example.net>", "250")
		expectRateLimitRefusals(t, b, 0)
		c.expect("RCPT TO:<r2@example.net>", "421")
		expectRateLimitRefusals(t, b, 1)
	})

	// Counted before too: kept so the three stages stay alike.
	t.Run("EHLO: IP alone with unit connections", func(t *testing.T) {
		addr, b := startRateLimitedRelay(t, oneDimensionTOML(`["IP"]`, 1, "connections"))
		dialUnitTestClient(t, addr).expect("EHLO client.example.org", "250")
		expectRateLimitRefusals(t, b, 0)
		dialUnitTestClient(t, addr).expect("EHLO client.example.org", "421")
		expectRateLimitRefusals(t, b, 1)
	})
}

// PR #29 review, round 2: window_seconds left out is the documented minute.
// It used to be a zero window, which restarts whenever the clock has moved
// since the last check, so the dimension never limited anything. Keyed on
// FROM, which is charged at MAIL FROM with or without a unit, so only the
// window is under test.
func TestAudit_RateLimitWindowDefaultsToAMinute(t *testing.T) {
	rl := rateLimiterFromTOML(t, "enabled = true\n[[dimensions]]\nname = \"per-sender\"\nkeys = [\"FROM\"]\nlimit = 2\n")
	msg := SessionContext{RemoteAddr: "192.0.2.10", From: "sender@example.org", Stage: StageMail}
	for i := 1; i <= 3; i++ {
		time.Sleep(2 * time.Millisecond) // so a zero window has always expired
		err := rl.CheckRateLimit(msg)
		if refused := err != nil; refused != (i == 3) {
			t.Fatalf("message %d at a limit of 2 without window_seconds: err = %v, want refused = %v", i, err, i == 3)
		}
	}
	if got := rl.GetStats()["dimensions"].([]map[string]any)[0]["window"]; got != "1m0s" {
		t.Errorf("window = %v, want 1m0s", got)
	}
}
