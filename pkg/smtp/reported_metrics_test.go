package smtp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	gosmtp "github.com/emersion/go-smtp"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/config"
)

func TestRateLimitMetricsForSMTPCommands(t *testing.T) {
	for _, stage := range []struct {
		name string
		key  string
	}{
		{"connect", "IP"},
		{"mail", "FROM"},
		{"rcpt", "TO"},
	} {
		t.Run(stage.name, func(t *testing.T) {
			backend := createTestBackend(t)
			backend.RateLimiter = NewRateLimiter(config.RateLimitConfig{
				Enabled: true,
				Dimensions: []config.RateLimitDimension{{
					Name: stage.name, Keys: []string{stage.key}, Limit: 1, WindowSeconds: 60,
				}},
			}, nil, backend.Logger)
			t.Cleanup(backend.RateLimiter.Shutdown)

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := gosmtp.NewServer(backend)
			server.Domain = "test.example.com"
			server.ReadTimeout = 5 * time.Second
			server.WriteTimeout = 5 * time.Second
			go server.Serve(listener)
			t.Cleanup(func() {
				server.Close()
				listener.Close()
			})

			attempt := func() error {
				conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				client := gosmtp.NewClient(conn)
				client.CommandTimeout = 5 * time.Second
				defer client.Close()
				err = client.Hello("client.example.com")
				if stage.key == "IP" {
					return err
				}
				if err != nil {
					t.Fatalf("EHLO: %v", err)
				}
				err = client.Mail("alice@example.com", nil)
				if stage.key == "FROM" {
					return err
				}
				if err != nil {
					t.Fatalf("MAIL FROM: %v", err)
				}
				return client.Rcpt("bob@example.com", nil)
			}
			if err := attempt(); err != nil {
				t.Fatalf("first command should succeed: %v", err)
			}
			assertRefused(t, attempt(), &gosmtp.SMTPError{
				Code: 421, EnhancedCode: gosmtp.EnhancedCode{4, 3, 2},
				Message: "rate limit exceeded, please slow down",
			})

			for _, result := range []string{"allowed", "rejected"} {
				checks := testutil.ToFloat64(backend.Metrics.RateLimitChecks.WithLabelValues(stage.name, result))
				if checks != 1 {
					t.Errorf("%s checks = %v, want 1", result, checks)
				}
			}
			violations := testutil.ToFloat64(backend.Metrics.RateLimitViolations.WithLabelValues(stage.name))
			if violations != 1 {
				t.Errorf("violations = %v, want 1", violations)
			}
		})
	}
}

func TestSMTPMetricsReportDKIMResult(t *testing.T) {
	const message = "From: alice@example.com\r\n\r\nTest message.\r\n"
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var signed strings.Builder
	if err := dkim.Sign(&signed, strings.NewReader(message), &dkim.SignOptions{
		Domain: "example.com", Selector: "test", Signer: privateKey,
	}); err != nil {
		t.Fatal(err)
	}

	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	dnsServer := &dns.Server{
		PacketConn:        dnsConn,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
			response := new(dns.Msg).SetReply(query)
			if query.Question[0].Name == "test._domainkey.example.com." {
				response.Answer = []dns.RR{&dns.TXT{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
					Txt: []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(publicKey)},
				}}
			}
			_ = w.WriteMsg(response)
		}),
	}
	go dnsServer.ActivateAndServe()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		dnsConn.Close()
		t.Fatal("test DNS resolver did not start")
	}
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, dnsConn.LocalAddr().String())
		},
	}
	for _, tc := range []struct{ result, email string }{
		{"pass", signed.String()},
		{"fail", strings.Replace(signed.String(), "Test message.", "Other body.", 1)},
		{"none", message},
	} {
		t.Run(tc.result, func(t *testing.T) {
			backend := createTestBackend(t)
			session := nonASCIISession()
			session.serverConfig.DMARCCheck = true
			session.dnsResolver = resolver
			session.metrics = backend.Metrics
			if err := session.performPreDeliveryChecks(t.Context(), tc.email); err != nil {
				t.Fatal(err)
			}
			got := testutil.ToFloat64(session.metrics.SMTPDKIMChecks.WithLabelValues(session.serverName(), tc.result))
			if got != 1 {
				t.Errorf("DKIM %s count = %v, want 1", tc.result, got)
			}
		})
	}
}
