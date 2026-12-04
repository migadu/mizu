package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/smtp"
)

func TestSMTPShutdownDrainsDeliveryAndClosesIdle(t *testing.T) {
	deliveryStarted := make(chan struct{})
	finishDelivery := make(chan struct{})
	finish := sync.OnceFunc(func() { close(finishDelivery) })
	delivery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(deliveryStarted)
		select {
		case <-finishDelivery:
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer delivery.Close()
	defer finish()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		Name: "test", Type: "relay", ListenAddr: addr, Hostname: "smtp.example.com",
		TimeoutSeconds: 300, ShutdownTimeoutSeconds: 5,
		Delivery: config.DeliveryConfig{URL: delivery.URL, MaxRetryAttempts: 1},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	backend := &smtp.Backend{
		ServerConfig: cfg, GlobalConfig: &config.Config{}, Logger: logger,
		HTTPClient: delivery.Client(), ActiveSessionsWg: &sync.WaitGroup{},
		ShutdownChan: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSMTPServerInstance(ctx, cfg, backend, nil, logger, &atomic.Int32{})
	}()
	idle := dialShutdownSMTP(t, addr)
	idle.command(t, 250, "EHLO client.example.com")
	active := dialShutdownSMTP(t, addr)
	active.command(t, 250, "EHLO client.example.com")
	active.command(t, 250, "MAIL FROM:<sender@example.com>")
	active.command(t, 250, "RCPT TO:<recipient@example.com>")
	active.command(t, 354, "DATA")
	body := active.conn.DotWriter()
	if _, err := io.WriteString(body, "From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\n\r\nHello\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-deliveryStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("delivery did not start")
	}

	close(backend.ShutdownChan)
	cancel()
	if err := idle.raw.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	idle.expectShutdown(t)
	select {
	case <-done:
		t.Fatal("SMTP listener stopped before the active delivery finished")
	default:
	}
	finish()
	if _, _, err := active.conn.ReadResponse(250); err != nil {
		t.Fatalf("delivery reply: %v", err)
	}
	active.expectShutdown(t)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SMTP listener did not drain after the delivery finished")
	}
}

type shutdownSMTPClient struct {
	raw  net.Conn
	conn *textproto.Conn
}

func dialShutdownSMTP(t *testing.T, addr string) shutdownSMTPClient {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		raw, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			client := shutdownSMTPClient{raw: raw, conn: textproto.NewConn(raw)}
			t.Cleanup(func() { _ = client.conn.Close() })
			if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := client.conn.ReadResponse(220); err != nil {
				t.Fatal(err)
			}
			return client
		}
		select {
		case <-timer.C:
			t.Fatalf("connect to SMTP listener: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (c shutdownSMTPClient) command(t *testing.T, code int, command string) {
	t.Helper()
	if err := c.conn.PrintfLine("%s", command); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.conn.ReadResponse(code); err != nil {
		t.Fatalf("%s: %v", command, err)
	}
}

func (c shutdownSMTPClient) expectShutdown(t *testing.T) {
	t.Helper()
	_, msg, err := c.conn.ReadResponse(421)
	if err != nil {
		t.Fatalf("shutdown reply: %v", err)
	}
	if !strings.HasPrefix(msg, "4.3.2 ") {
		t.Fatalf("shutdown reply = 421 %s, want enhanced code 4.3.2", msg)
	}
	if _, err := c.conn.ReadLine(); err != io.EOF {
		t.Fatalf("after shutdown reply: %v, want EOF", err)
	}
}
