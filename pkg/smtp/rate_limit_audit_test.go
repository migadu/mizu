package smtp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	gosmtp "github.com/migadu/go-smtp"

	"migadu/mizu/pkg/config"
)

// Audit A9 (docs/security-audit-todo.md): the TO / TO_DOMAIN rate-limit key was
// built from the FIRST recipient of the transaction, while the recipient being
// added is the last. A sender who put any throwaway address first never
// incremented the victim's key, so a per-recipient limit did not limit.
func TestAudit_ToRateLimitCountsTheRecipientBeingAdded(t *testing.T) {
	for _, key := range []string{"TO", "TO_DOMAIN"} {
		t.Run(key, func(t *testing.T) {
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			rl := NewRateLimiter(config.RateLimitConfig{
				Enabled: true,
				Dimensions: []config.RateLimitDimension{
					{Keys: []string{key}, Limit: 3, WindowSeconds: 60},
				},
			}, nil, logger)
			defer rl.Shutdown()

			cfg := config.DefaultConfig()
			cfg.Local = true
			sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com", MaxRecipientsPerMessage: 100}

			blocked := 0
			for i := 0; i < 10; i++ {
				s := &Session{
					serverConfig: &sc,
					globalConfig: &cfg,
					Logger:       logger,
					remoteAddr:   "192.0.2.1",
					ctx:          context.Background(),
					commandState: stateMail,
					from:         "sender@example.org",
					rateLimiter:  rl,
				}
				// A different throwaway first recipient each time, then the victim.
				if err := s.Rcpt(context.Background(), fmt.Sprintf("decoy%d@decoy%d.example", i, i), nil); err != nil {
					t.Fatalf("decoy RCPT %d: %v", i, err)
				}
				if err := s.Rcpt(context.Background(), "victim@victim.example", nil); err != nil {
					blocked++
				}
			}
			if blocked != 7 {
				t.Fatalf("victim addressed 10 times at a limit of 3: %d refused, want 7", blocked)
			}
		})
	}
}

type captureCluster struct {
	sent [][]byte
}

func (c *captureCluster) BroadcastRateLimit(data []byte) error {
	c.sent = append(c.sent, append([]byte(nil), data...))
	return nil
}
func (c *captureCluster) RegisterRateLimitHandler(func([]byte)) {}
func (c *captureCluster) LocalNodeName() string                 { return "node-a" }

// Audit B10: windows are reset lazily, on the next hit for the same key. A key
// that is never used again on this node kept its last count forever, and
// sendGossip reported every non-zero count with ReportedAt = now. Peers took
// that as fresh and kept charging it against the key in each new window: one
// burst on one node throttled that sender or recipient cluster-wide until the
// key happened to be used on the originating node again.
func TestAudit_ExpiredRateLimitWindowsAreNotGossiped(t *testing.T) {
	cc := &captureCluster{}
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:               true,
		GossipEnabled:         true,
		GossipIntervalSeconds: 3600, // the test drives sendGossip itself
		Dimensions: []config.RateLimitDimension{
			{Name: "per-sender", Keys: []string{"FROM"}, Limit: 3, WindowSeconds: 1},
		},
	}, cc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer rl.Shutdown()

	for i := 0; i < 3; i++ {
		if err := rl.CheckRateLimit(SessionContext{RemoteAddr: "192.0.2.1", From: "x@victim.example", Stage: StageMail}); err != nil {
			t.Fatalf("hit %d: %v", i, err)
		}
	}

	rl.sendGossip()
	if len(cc.sent) != 1 {
		t.Fatalf("live window: %d broadcasts, want 1", len(cc.sent))
	}

	time.Sleep(1100 * time.Millisecond) // the 1s window is over
	cc.sent = nil
	rl.sendGossip()
	for _, payload := range cc.sent {
		var items []RateLimitData
		if err := json.Unmarshal(payload, &items); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		for _, item := range items {
			if item.Count > 0 {
				t.Errorf("expired window still gossiped: key=%q count=%d", item.CompositeKey, item.Count)
			}
		}
	}
}

// Audit A10: a whitelisted sender or sender domain exempted the session from
// EVERY dimension, including IP - and it was matched against the bare MAIL
// FROM, which on port 25 anyone can set. Claiming a whitelisted address was a
// free pass through all rate limiting.
//
// An unauthenticated MAIL FROM now only lifts the dimensions keyed on the
// sender alone (composite dimensions are covered by
// TestAudit_UnverifiedWhitelistedSenderLiftsOnlySenderOnlyDimensions). That
// keeps the point of the whitelist (a trusted sender is not throttled for its
// own volume) and gives a forger no volume: a limit keyed on the sender alone
// can be dodged with any made-up address anyway.
func TestAudit_ForgedWhitelistedSenderDoesNotBypassIPLimit(t *testing.T) {
	newLimiter := func() *RateLimiter {
		return NewRateLimiter(config.RateLimitConfig{
			Enabled:            true,
			WhitelistedDomains: []string{"trusted.example"},
			Dimensions: []config.RateLimitDimension{
				{Name: "per-ip", Keys: []string{"IP"}, Limit: 2, WindowSeconds: 60},
				{Name: "per-to", Keys: []string{"TO"}, Limit: 3, WindowSeconds: 60},
				{Name: "per-sender-domain", Keys: []string{"FROM_DOMAIN"}, Limit: 2, WindowSeconds: 60},
			},
		}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}

	// An IP dimension counts messages unless told otherwise (PR #29 review,
	// F4), so it is checked at MAIL FROM, next to the forged sender.
	t.Run("unauthenticated: IP limit still applies", func(t *testing.T) {
		rl := newLimiter()
		defer rl.Shutdown()
		blocked := 0
		for i := 0; i < 10; i++ {
			if err := rl.CheckRateLimit(SessionContext{RemoteAddr: "203.0.113.9", From: "ceo@trusted.example", Stage: StageMail}); err != nil {
				blocked++
			}
		}
		if blocked != 8 {
			t.Fatalf("10 messages at an IP limit of 2 with a forged whitelisted sender: %d refused, want 8", blocked)
		}
	})

	t.Run("unauthenticated: recipient limit still applies", func(t *testing.T) {
		rl := newLimiter()
		defer rl.Shutdown()
		blocked := 0
		for i := 0; i < 10; i++ {
			if err := rl.CheckRateLimit(SessionContext{RemoteAddr: "203.0.113.9", From: "ceo@trusted.example",
				To: []string{"victim@example.net"}, Stage: StageRcpt}); err != nil {
				blocked++
			}
		}
		if blocked != 7 {
			t.Fatalf("10 hits at a recipient limit of 3 with a forged whitelisted sender: %d refused, want 7", blocked)
		}
	})

	t.Run("unauthenticated: sender-keyed limit is lifted", func(t *testing.T) {
		rl := newLimiter()
		defer rl.Shutdown()
		// Different IPs so only the FROM_DOMAIN dimension (limit 2) could bite.
		for i := 0; i < 10; i++ {
			ctx := SessionContext{RemoteAddr: fmt.Sprintf("203.0.113.%d", i+1), From: "news@trusted.example", Stage: StageMail}
			if err := rl.CheckRateLimit(ctx); err != nil {
				t.Fatalf("hit %d: a whitelisted sender domain must not be limited by FROM_DOMAIN: %v", i+1, err)
			}
		}
	})

	t.Run("authenticated: sender is verified, all dimensions lifted", func(t *testing.T) {
		rl := newLimiter()
		defer rl.Shutdown()
		for i := 0; i < 10; i++ {
			ctx := SessionContext{RemoteAddr: "203.0.113.9", From: "ceo@trusted.example", AuthenticatedUser: "ceo@trusted.example",
				To: []string{"victim@example.net"}, Stage: StageRcpt}
			if err := rl.CheckRateLimit(ctx); err != nil {
				t.Fatalf("hit %d: an authenticated whitelisted sender must be exempt: %v", i+1, err)
			}
		}
	})
}

// whitelistedTrustedTOML whitelists the sender domain trusted.example: put it
// in front of a [server.rate_limit] body such as oneDimensionTOML's.
const whitelistedTrustedTOML = "whitelisted_domains = [\"trusted.example\"]\n"

// askAs asks rl at stage from 203.0.113.9 with the context a session passes
// there (see sessionAt): the sender from MAIL FROM on, logged in as that
// sender when authenticated, and one recipient at RCPT TO.
func askAs(rl *RateLimiter, stage RateLimitStage, from string, authenticated bool) error {
	ctx := SessionContext{RemoteAddr: "203.0.113.9", Stage: stage}
	if stage >= StageMail {
		ctx.From = from
		if authenticated {
			ctx.AuthenticatedUser = from
		}
	}
	if stage == StageRcpt {
		ctx.To = []string{"victim@example.net"}
	}
	return rl.CheckRateLimit(ctx)
}

// PR #29 review: A10 was meant to let an unverified whitelisted sender lift
// only the FROM / FROM_DOMAIN dimensions, never IP or recipient limits. It
// lifted every dimension with a FROM or FROM_DOMAIN key, composite ones
// included, so a client that put a whitelisted address in MAIL FROM was not
// limited by ["IP", "FROM"] (mail as that address from one host) or
// ["FROM", "TO"] (mail as that address to one recipient). Unauthenticated, a
// sender match now lifts a dimension only when every one of its keys is FROM
// or FROM_DOMAIN. Authenticated, MAIL FROM has passed allowed_from, and the
// match lifts every dimension of MAIL FROM and RCPT TO, as before.
//
// Each case has a limit of 1 and asks twice at the dimension's own stage: the
// whitelisted sender is refused the second time unless the dimension is
// lifted, and another sender always is, so the dimension does apply.
func TestAudit_UnverifiedWhitelistedSenderLiftsOnlySenderOnlyDimensions(t *testing.T) {
	for _, tc := range []struct {
		keys          string // TOML array
		unit          string // "" = the default for the keys
		authenticated bool
		lifted        bool
	}{
		// Keyed on the sender alone: lifted, logged in or not.
		{keys: `["FROM"]`, lifted: true},
		{keys: `["FROM_DOMAIN"]`, lifted: true},
		{keys: `["FROM", "FROM_DOMAIN"]`, lifted: true},
		{keys: `["from", "From_Domain"]`, lifted: true}, // keys are case-insensitive
		{keys: `["FROM"]`, unit: "recipients", lifted: true},
		// Another key as well: the client's word about the sender says
		// nothing about a host or a recipient.
		{keys: `["IP", "FROM"]`},               // was lifted
		{keys: `["FROM_DOMAIN", "IP"]`},        // was lifted
		{keys: `["FROM", "TO"]`},               // was lifted
		{keys: `["FROM_DOMAIN", "TO_DOMAIN"]`}, // was lifted
		{keys: `["IP"]`},
		{keys: `["TO"]`},
		// Logged in: every dimension of MAIL FROM and RCPT TO.
		{keys: `["IP", "FROM"]`, authenticated: true, lifted: true},
		{keys: `["FROM", "TO"]`, authenticated: true, lifted: true},
		{keys: `["IP"]`, authenticated: true, lifted: true},
		{keys: `["TO"]`, authenticated: true, lifted: true},
	} {
		name := tc.keys
		if tc.unit != "" {
			name += " unit=" + tc.unit
		}
		if tc.authenticated {
			name += " authenticated"
		}
		t.Run(name, func(t *testing.T) {
			for _, sender := range []string{"ceo@trusted.example", "someone@example.org"} {
				rl := rateLimiterFromTOML(t, whitelistedTrustedTOML+oneDimensionTOML(tc.keys, 1, tc.unit))
				stage := rl.dimensions[0].stage
				lifted := tc.lifted && sender == "ceo@trusted.example"
				for ask := 1; ask <= 2; ask++ {
					err := askAs(rl, stage, sender, tc.authenticated)
					if refused, want := err != nil, ask == 2 && !lifted; refused != want {
						t.Errorf("%s, ask %d at %s: err = %v, want refused = %v", sender, ask, stageNames[stage], err, want)
					}
				}
			}
		})
	}
}

// The same rule through Session.Mail and Session.Rcpt, which hand the limiter
// the session's login: logged in, MAIL FROM has passed allowed_from and a
// whitelisted sender lifts ["IP", "FROM"] and ["FROM", "TO"]; without a login
// it lifts neither. The login need not be the sender: an account that
// allowed_from lets send as it (an alias, a shared address) lifts them too.
func TestAudit_WhitelistedSenderInASessionIsLiftedOnlyWhenLoggedIn(t *testing.T) {
	const sender, rcpt = "ceo@trusted.example", "victim@example.net"
	logins := []string{
		sender,              // logged in as the sender
		"alice@example.org", // logged in as an account allowed to send as it
		"",                  // not logged in
	}
	for _, tc := range []struct {
		keys string // TOML array
		send func(*Session) error
	}{
		{`["IP", "FROM"]`, func(s *Session) error {
			defer s.Reset()
			return s.Mail(context.Background(), sender, nil)
		}},
		{`["FROM", "TO"]`, func(s *Session) error {
			defer s.Reset()
			if err := s.Mail(context.Background(), sender, nil); err != nil {
				return fmt.Errorf("MAIL FROM: %w", err)
			}
			return s.Rcpt(context.Background(), rcpt, nil)
		}},
	} {
		for _, login := range logins {
			t.Run(fmt.Sprintf("%s login=%q", tc.keys, login), func(t *testing.T) {
				s := &Session{
					serverConfig: &config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"},
					globalConfig: &config.Config{Local: true}, // no SPF or MX lookups
					Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
					remoteAddr:   "203.0.113.9",
					ctx:          context.Background(),
					helo:         "client.example.org",
					commandState: stateHelo,
					to:           []string{},
					rateLimiter:  rateLimiterFromTOML(t, whitelistedTrustedTOML+oneDimensionTOML(tc.keys, 1, "")),
				}
				if login != "" {
					s.authenticator = &masterAuthenticator{login: login, identity: login, allowed: []string{sender}}
					s.isAuthenticated, s.authenticatedUser = true, login
				}
				if err := tc.send(s); err != nil {
					t.Fatalf("first message: %v", err)
				}
				var smtpErr *gosmtp.SMTPError
				switch err := tc.send(s); {
				case login != "" && err != nil:
					t.Errorf("second message, logged in as %s: %v, want it accepted", login, err)
				case login == "" && !(errors.As(err, &smtpErr) && smtpErr.Code == 421):
					t.Errorf("second message, not logged in: err = %v, want the 421 rate-limit refusal", err)
				}
			})
		}
	}
}

// A sender match never lifts a connections dimension: NewSession charges it
// when a greeting opens a session, before any MAIL FROM, and asks with the
// peer address alone. A session that sends as a whitelisted sender, logged in
// or not, has still cost its address a connection.
func TestAudit_WhitelistedSenderNeverLiftsAConnectionsDimension(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(fmt.Sprintf("authenticated=%v", authenticated), func(t *testing.T) {
			rl := rateLimiterFromTOML(t, whitelistedTrustedTOML+oneDimensionTOML(`["IP"]`, 1, "connections"))
			if err := askAs(rl, StageConnect, "", false); err != nil {
				t.Fatalf("first session: %v", err)
			}
			for _, stage := range []RateLimitStage{StageMail, StageRcpt} {
				if err := askAs(rl, stage, "ceo@trusted.example", authenticated); err != nil {
					t.Fatalf("%s as the whitelisted sender: %v", stageNames[stage], err)
				}
			}
			if askAs(rl, StageConnect, "", false) == nil {
				t.Fatal("second session from the address at a limit of 1 connection was not refused")
			}
		})
	}
}

// A whitelisted IP lifts every dimension at every stage, even for a sender
// that is neither whitelisted nor logged in.
func TestAudit_WhitelistedIPLiftsEveryDimension(t *testing.T) {
	const dimensions = "enabled = true\n" +
		"[[dimensions]]\nname = \"connections-per-ip\"\nkeys = [\"IP\"]\nlimit = 1\nunit = \"connections\"\n" +
		"[[dimensions]]\nname = \"messages-per-ip\"\nkeys = [\"IP\"]\nlimit = 1\n" +
		"[[dimensions]]\nname = \"per-ip-sender\"\nkeys = [\"IP\", \"FROM\"]\nlimit = 1\n" +
		"[[dimensions]]\nname = \"per-sender\"\nkeys = [\"FROM\"]\nlimit = 1\n" +
		"[[dimensions]]\nname = \"per-sender-recipient\"\nkeys = [\"FROM\", \"TO\"]\nlimit = 1\n" +
		"[[dimensions]]\nname = \"per-recipient\"\nkeys = [\"TO\"]\nlimit = 1\n"
	for _, tc := range []struct {
		whitelist string
		lifted    bool
	}{
		{`["203.0.113.0/24"]`, true}, // askAs asks from 203.0.113.9
		{`["198.51.100.0/24"]`, false},
	} {
		t.Run("whitelisted_ips = "+tc.whitelist, func(t *testing.T) {
			rl := rateLimiterFromTOML(t, "whitelisted_ips = "+tc.whitelist+"\n"+dimensions)
			for _, stage := range []RateLimitStage{StageConnect, StageMail, StageRcpt} {
				for ask := 1; ask <= 2; ask++ {
					err := askAs(rl, stage, "someone@example.org", false)
					if refused, want := err != nil, ask == 2 && !tc.lifted; refused != want {
						t.Errorf("ask %d at %s: err = %v, want refused = %v", ask, stageNames[stage], err, want)
					}
				}
			}
		})
	}
}
