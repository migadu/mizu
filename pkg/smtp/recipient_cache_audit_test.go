package smtp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"migadu/mizu/pkg/config"

	"github.com/migadu/go-smtp"
)

// Audit B15 (docs/security-audit-todo.md): a delivery 403 means "this
// delivery is not authorized" - in this system, a recipient blocking a sender.
// It used to be cached under the recipient alone and gossiped, so one blocked
// sender made every other sender's mail to that recipient bounce with a
// permanent 550 for the cache TTL, cluster-wide. A recipient who blocks one
// sender expects everyone else's mail to keep arriving.
func TestAudit_Delivery403DoesNotBlockOtherSenders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Mail-From") == "blocked@sender.example" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dt := NewDistributedTracker(NewConnectionTracker(100, 10, 0, nil), nil, "", "",
		DistributedConfig{
			Hostname:          "server1",
			Cluster:           newMockCluster(),
			GossipInterval:    time.Hour,
			S3SyncInterval:    time.Hour,
			GlobalMaxPerIP:    20,
			RecipientCacheTTL: 5 * time.Minute,
		}, logger)
	defer dt.Stop()

	cfg := config.DefaultConfig()
	sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"}
	sc.Delivery.URL = backend.URL
	sc.Delivery.MaxRetryAttempts = 1

	newSession := func(from string) *Session {
		return &Session{
			ctx:          context.Background(),
			serverConfig: &sc,
			globalConfig: &cfg,
			Logger:       logger,
			remoteAddr:   "192.0.2.1",
			from:         from,
			distTracker:  dt,
			httpClient:   backend.Client(),
		}
	}
	const msg = "From: x@sender.example\r\nSubject: x\r\n\r\nbody\r\n"
	const rcpt = "victim@example.com"

	err := deliverTo(newSession("blocked@sender.example"), msg, rcpt)
	se, ok := err.(*smtp.SMTPError)
	if !ok || se.Code != 550 {
		t.Fatalf("blocked sender: got %v, want a 550", err)
	}

	if err := deliverTo(newSession("friend@other.example"), msg, rcpt); err != nil {
		t.Fatalf("another sender to the same recipient must still be delivered, got: %v", err)
	}

	// And nothing about the 403 may be gossiped to peers.
	if snap := dt.createSnapshot(); snap.RecipientCache != nil {
		t.Fatalf("a delivery 403 must not enter the gossiped recipient cache: %+v", snap.RecipientCache)
	}
}

// A delivery 403 (the recipient refuses this sender) used to be permanent only
// on servers with the recipient cache enabled - a leftover from when the 403
// was cached. Elsewhere it was a 451, so the sending MTA retried for days
// something that cannot succeed. The verdict does not depend on a cache.
func TestAudit_Delivery403IsPermanentWithoutRecipientCache(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer backend.Close()

	cfg := config.DefaultConfig()
	sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"}
	sc.Delivery.URL = backend.URL
	sc.Delivery.MaxRetryAttempts = 1
	s := &Session{
		ctx: context.Background(), serverConfig: &sc, globalConfig: &cfg,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		remoteAddr: "192.0.2.1", from: "blocked@sender.example",
		httpClient: backend.Client(), // no distTracker
	}

	err := deliverTo(s, "Subject: x\r\n\r\nbody\r\n", "rcpt@example.com")
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("got %v, want a permanent 550", err)
	}
}

// deliverTo delivers msg to a single recipient through the session.
func deliverTo(s *Session, msg, rcpt string) error {
	s.to = []string{rcpt}
	return s.deliverSynchronous(context.Background(), msg)
}

// With one request for all recipients, a 404 is a verdict on the request. It
// is a verdict on a recipient - a permanent 550, cached - only when there was
// exactly one. With several it names none of them: cached against every
// recipient it would refuse mail to mailboxes that exist, and a 550 as the one
// reply to DATA bounced the message for all of them, so it is the temporary
// 451.
func TestAudit_Delivery404IsCachedOnlyForASingleRecipient(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dt := NewDistributedTracker(NewConnectionTracker(100, 10, 0, nil), nil, "", "",
		DistributedConfig{
			Hostname: "server1", Cluster: newMockCluster(),
			GossipInterval: time.Hour, S3SyncInterval: time.Hour,
			GlobalMaxPerIP: 20, RecipientCacheTTL: 5 * time.Minute,
		}, logger)
	defer dt.Stop()

	cfg := config.DefaultConfig()
	sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"}
	sc.Delivery.URL = backend.URL
	sc.Delivery.MaxRetryAttempts = 1
	off := false
	sc.EnableEnvelopeToHeader = &off // one request for all recipients
	newSession := func(to ...string) *Session {
		return &Session{
			ctx: context.Background(), serverConfig: &sc, globalConfig: &cfg, Logger: logger,
			remoteAddr: "192.0.2.1", from: "a@sender.example", to: to,
			distTracker: dt, httpClient: backend.Client(),
		}
	}
	const msg = "Subject: x\r\n\r\nbody\r\n"

	err := newSession("a@example.com", "b@example.com").deliverSynchronous(context.Background(), msg)
	checkReply(t, "multi-recipient 404", err, 451, smtp.EnhancedCode{4, 4, 0})
	if dt.IsRecipientCached("a@example.com") || dt.IsRecipientCached("b@example.com") {
		t.Fatal("a 404 for a multi-recipient request was cached against a recipient")
	}

	err = newSession("gone@example.com").deliverSynchronous(context.Background(), msg)
	checkReply(t, "single-recipient 404", err, 550, smtp.EnhancedCode{5, 1, 1})
	if !dt.IsRecipientCached("gone@example.com") {
		t.Fatal("a 404 for a single recipient should be cached")
	}
}

// The same for a 403 (a recipient refusing this sender): for a request with
// several recipients it does not say which one refuses, and a 550 bounced the
// message for the others too, so it is the temporary 451. For one recipient
// it stays a permanent 550 5.7.1, and is never cached.
func TestAudit_Delivery403ForSeveralRecipientsIsTemporary(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer backend.Close()

	dt := newRecipientCacheTracker(t)
	cfg := config.DefaultConfig()
	sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"}
	sc.Delivery.URL = backend.URL
	sc.Delivery.MaxRetryAttempts = 1
	off := false
	sc.EnableEnvelopeToHeader = &off // one request for all recipients
	newSession := func(to ...string) *Session {
		return &Session{
			ctx: context.Background(), serverConfig: &sc, globalConfig: &cfg,
			Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			remoteAddr: "192.0.2.1", from: "a@sender.example", to: to,
			distTracker: dt, httpClient: backend.Client(),
		}
	}
	const msg = "Subject: x\r\n\r\nbody\r\n"

	err := newSession("a@example.com", "b@example.com").deliverSynchronous(context.Background(), msg)
	checkReply(t, "multi-recipient 403", err, 451, smtp.EnhancedCode{4, 4, 0})
	if dt.IsRecipientCached("a@example.com") || dt.IsRecipientCached("b@example.com") {
		t.Error("a 403 for a multi-recipient request was cached against a recipient")
	}

	err = newSession("blocked@example.com").deliverSynchronous(context.Background(), msg)
	checkReply(t, "single-recipient 403", err, 550, smtp.EnhancedCode{5, 7, 1})
	if dt.IsRecipientCached("blocked@example.com") {
		t.Error("a 403 was cached")
	}

	mu.Lock()
	defer mu.Unlock()
	if requests != 2 {
		t.Errorf("got %d delivery requests, want 2 (one per message)", requests)
	}
}

// In the default mode (enable_envelope_to_header unset) there is one request
// per recipient, so a 404 or a 403 names its recipient even in a message with
// several, and keeps its verdict: the reply to DATA is the permanent 550, and
// a 404 is cached against that recipient (with the recipient cache on, as
// here). What decides it is how many recipients the request carried, not the
// message: counted on the message, both would be the 451, and an address that
// does not exist would be retried until the sender's queue expires, and never
// cached.
func TestAudit_PerRecipientDelivery404Or403IsPermanent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int // the backend's answer to the second request
		enhanced smtp.EnhancedCode
		cached   bool // whether the second recipient then is in the recipient cache
	}{
		{"403", http.StatusForbidden, smtp.EnhancedCode{5, 7, 1}, false},
		{"404", http.StatusNotFound, smtp.EnhancedCode{5, 1, 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var mailTo []string // X-Mail-To of each request, in order
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				mailTo = append(mailTo, r.Header.Get("X-Mail-To"))
				first := len(mailTo) == 1
				mu.Unlock()
				if first {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer backend.Close()

			dt := newRecipientCacheTracker(t)
			cfg := config.DefaultConfig()
			sc := config.ServerConfig{Name: "t", Type: "relay", Hostname: "mx.example.com"}
			sc.Delivery.URL = backend.URL
			sc.Delivery.MaxRetryAttempts = 1
			// sc.EnableEnvelopeToHeader stays nil: one request per recipient.
			s := &Session{
				ctx: context.Background(), serverConfig: &sc, globalConfig: &cfg,
				Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
				remoteAddr: "192.0.2.1", from: "a@sender.example",
				to:          []string{"a@example.com", "b@example.com"},
				distTracker: dt, httpClient: backend.Client(),
			}

			err := s.deliverSynchronous(context.Background(), "Subject: x\r\n\r\nbody\r\n")
			checkReply(t, "reply to DATA", err, 550, tc.enhanced)

			mu.Lock()
			got := slices.Clone(mailTo)
			mu.Unlock()
			if want := []string{"a@example.com", "b@example.com"}; !slices.Equal(got, want) {
				t.Errorf("delivery requests (X-Mail-To): got %q, want %q", got, want)
			}
			if dt.IsRecipientCached("a@example.com") {
				t.Error("a@example.com, which the first request delivered, was cached")
			}
			if got := dt.IsRecipientCached("b@example.com"); got != tc.cached {
				t.Errorf("b@example.com in the recipient cache: got %v, want %v", got, tc.cached)
			}
		})
	}
}

// A recipient the delivery backend answered 404 for (the recipient cache of
// the distributed tracker) is refused at RCPT TO until the entry expires, for
// that recipient alone, and the rest of the message goes through. The cache
// used to be read at delivery, where the one reply to DATA refused the message
// for every recipient: in the default per-recipient mode an existing recipient
// listed before the cached address had already been delivered (a false bounce,
// or a duplicate when the sender retried), and one listed after it, or any in
// single-request mode, never got the message. Recipient validation is off here;
// with it on, an address it accepts is not refused by the cache (validation is
// authoritative).
func TestAudit_CachedUnknownRecipientIsRefusedAtRcpt(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name   string
		toggle *bool // enable_envelope_to_header
	}{
		{"one request for all recipients", &off},
		{"one request per recipient", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deliveryURL, mailTo := recordingDelivery(t)
			dt := newRecipientCacheTracker(t)
			dt.CacheRecipientNotFound("unknown@example.com")

			be := createTestBackendWithURL(t, deliveryURL) // no recipient validation
			be.DistTracker = dt
			be.ServerConfig.EnableEnvelopeToHeader = tc.toggle
			client := serveBackend(t, be)

			if err := client.Hello("test.local"); err != nil {
				t.Fatalf("EHLO: %v", err)
			}
			if err := client.Mail("sender@example.com", nil); err != nil {
				t.Fatalf("MAIL FROM: %v", err)
			}
			checkReply(t, "RCPT TO the cached address", client.Rcpt("unknown@example.com", nil),
				550, smtp.EnhancedCode{5, 1, 1})
			if err := client.Rcpt("good@example.com", nil); err != nil {
				t.Fatalf("RCPT TO good@example.com: %v", err)
			}
			if err := sendTestMessage(t, client); err != nil {
				t.Errorf("end of DATA: got %v, want 250 for good@example.com", err)
			}
			if got := mailTo(); !slices.Equal(got, []string{"good@example.com"}) {
				t.Errorf("delivery requests (X-Mail-To): got %q, want one, for good@example.com", got)
			}
		})
	}
}

// The recipient cache is read at RCPT TO and nowhere else, so an entry that
// turns up after a recipient was accepted does not refuse the delivery. On the
// production MX recipient validation accepts the address and clears its
// entry, but the peer that got the 404 never hears of that and keeps
// gossiping the entry, which can land between RCPT TO and DATA. The cache used
// to be read again at delivery, where the one reply to DATA then refused the
// message for every recipient.
func TestAudit_RecipientCacheIsNotReadAtDelivery(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name   string
		toggle *bool    // enable_envelope_to_header
		want   []string // X-Mail-To of each delivery request
	}{
		{"one request for all recipients", &off, []string{"good@example.com,late@example.com"}},
		{"one request per recipient", nil, []string{"good@example.com", "late@example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deliveryURL, mailTo := recordingDelivery(t)
			dt := newRecipientCacheTracker(t)
			dt.CacheRecipientNotFound("late@example.com")

			be := createTestBackendWithURL(t, deliveryURL)
			be.DistTracker = dt
			be.ServerConfig.EnableEnvelopeToHeader = tc.toggle
			be.ServerConfig.RecipientValidation.Enabled = true
			be.RecipientValidator = &mockRecipientValidator{response: &RecipientValidationResponse{Accepted: true}}
			client := serveBackend(t, be)

			if err := client.Hello("test.local"); err != nil {
				t.Fatalf("EHLO: %v", err)
			}
			if err := client.Mail("sender@example.com", nil); err != nil {
				t.Fatalf("MAIL FROM: %v", err)
			}
			for _, rcpt := range []string{"good@example.com", "late@example.com"} {
				if err := client.Rcpt(rcpt, nil); err != nil {
					t.Fatalf("RCPT TO %s: %v", rcpt, err)
				}
			}
			gossipRecipientNotFound(t, dt, "late@example.com")

			if err := sendTestMessage(t, client); err != nil {
				t.Errorf("end of DATA: got %v, want 250", err)
			}
			if got := mailTo(); !slices.Equal(got, tc.want) {
				t.Errorf("delivery requests (X-Mail-To): got %q, want %q", got, tc.want)
			}
		})
	}
}

// Recipient validation is authoritative: an address the validation API
// accepts is not refused by a stale cache entry, and the acceptance clears
// the entry.
func TestAudit_ValidatedRecipientIsNotRefusedByTheRecipientCache(t *testing.T) {
	dt := newRecipientCacheTracker(t)
	dt.CacheRecipientNotFound("user@example.com")
	s := rcptSession(&countingRecipientValidator{}) // accepts every recipient
	s.distTracker = dt

	if err := s.Rcpt(context.Background(), "user@example.com", nil); err != nil {
		t.Fatalf("a recipient the validation API accepted was refused: %v", err)
	}
	if len(s.to) != 1 || s.to[0] != "user@example.com" {
		t.Fatalf("accepted recipient must be recorded, got %v", s.to)
	}
	if dt.IsRecipientCached("user@example.com") {
		t.Error("the stale cache entry was not cleared")
	}
}

// Clearing the entry and looking it up are separate critical sections, and a
// peer never hears of the clear: one still holding the entry can gossip it
// back in between. An address the validation API accepted is therefore not
// looked up at all, or it could be refused on the entry its acceptance has
// just cleared.
func TestAudit_ValidatedRecipientIsNotRefusedByAnEntryGossipedBack(t *testing.T) {
	const rcpt = "user@example.com"
	hook := &gossipBackOnClear{addr: rcpt}
	dt := newRecipientCacheTrackerLoggingTo(t, hook)
	hook.dt.Store(dt)
	dt.CacheRecipientNotFound(rcpt)
	s := rcptSession(&countingRecipientValidator{}) // accepts every recipient
	s.distTracker = dt

	err := s.Rcpt(context.Background(), rcpt, nil)
	if !hook.fired.Load() {
		t.Fatal("setup: the entry was not put back after the clear (ClearRecipientCache no longer logs it?)")
	}
	if err != nil {
		t.Fatalf("a recipient the validation API accepted was refused: %v", err)
	}
	if len(s.to) != 1 || s.to[0] != rcpt {
		t.Fatalf("accepted recipient must be recorded, got %v", s.to)
	}
}

// gossipBackOnClear is a distributed tracker's log handler. When the tracker
// logs that it cleared addr's recipient cache entry, the handler puts the
// entry back, as a peer's snapshot merged right after the clear would.
// ClearRecipientCache logs while it still holds recipientMu, which is why the
// map is written directly.
type gossipBackOnClear struct {
	addr  string
	dt    atomic.Pointer[DistributedTracker]
	fired atomic.Bool
}

// Enabled implements slog.Handler.
func (h *gossipBackOnClear) Enabled(context.Context, slog.Level) bool { return true }

// Handle implements slog.Handler.
func (h *gossipBackOnClear) Handle(_ context.Context, r slog.Record) error {
	if dt := h.dt.Load(); dt != nil && strings.HasPrefix(r.Message, "Cleared stale recipient cache entry") {
		dt.recipientNotFound[h.addr] = time.Now().Add(dt.recipientCacheTTL)
		h.fired.Store(true)
	}
	return nil
}

// WithAttrs implements slog.Handler.
func (h *gossipBackOnClear) WithAttrs([]slog.Attr) slog.Handler { return h }

// WithGroup implements slog.Handler.
func (h *gossipBackOnClear) WithGroup(string) slog.Handler { return h }

// gossipRecipientNotFound hands dt a peer's gossip snapshot whose recipient
// cache holds addr, the way memberlist delivers one, and stops the test if
// the entry did not land.
func gossipRecipientNotFound(t *testing.T, dt *DistributedTracker, addr string) {
	t.Helper()
	data, err := json.Marshal(&ConnectionSnapshot{
		Hostname:  "server2",
		Timestamp: time.Now(),
		RecipientCache: &RecipientCacheSnapshot{
			NotFound: map[string]time.Time{addr: time.Now().Add(time.Minute)},
		},
	})
	if err != nil {
		t.Fatalf("marshalling the peer snapshot: %v", err)
	}
	dt.handleGossipMessage(data)
	if !dt.IsRecipientCached(addr) {
		t.Fatalf("setup: the gossiped entry for %s is not in the cache", addr)
	}
}

// recordingDelivery serves, until the test ends, a delivery backend that
// accepts every request. It returns the backend's URL and a function giving
// the X-Mail-To of each request so far, in order.
func recordingDelivery(t *testing.T) (url string, mailTo func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("X-Mail-To"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)
	return backend.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// sendTestMessage sends a small message as DATA and returns the reply to the
// end of the data: nil for a 250.
func sendTestMessage(t *testing.T, client *smtp.Client) error {
	t.Helper()
	wc, err := client.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	message := "From: sender@example.com\r\n" +
		"To: good@example.com\r\n" +
		"Date: Mon, 23 Jun 2015 11:40:36 -0400\r\n" +
		"Message-ID: <test@example.com>\r\n" +
		"Subject: Test\r\n" +
		"\r\n" +
		"Test body\r\n"
	if _, err := io.WriteString(wc, message); err != nil {
		t.Fatalf("writing the message: %v", err)
	}
	return wc.Close()
}

// checkReply reports, without stopping the test, when err is not the SMTP
// reply code / enhanced. A nil err is an accepted command.
func checkReply(t *testing.T, what string, err error, code int, enhanced smtp.EnhancedCode) {
	t.Helper()
	var se *smtp.SMTPError
	if !errors.As(err, &se) {
		t.Errorf("%s: got %v, want %d %v", what, err, code, enhanced)
		return
	}
	if se.Code != code || se.EnhancedCode != enhanced {
		t.Errorf("%s: got %d %v %q, want %d %v", what, se.Code, se.EnhancedCode, se.Message, code, enhanced)
	}
}

// newRecipientCacheTracker returns a distributed tracker with the recipient
// cache on (5 min TTL), logging nowhere, stopped when the test ends.
func newRecipientCacheTracker(t *testing.T) *DistributedTracker {
	t.Helper()
	return newRecipientCacheTrackerLoggingTo(t, slog.NewTextHandler(io.Discard, nil))
}

// newRecipientCacheTrackerLoggingTo is newRecipientCacheTracker with its log
// going to h.
func newRecipientCacheTrackerLoggingTo(t *testing.T, h slog.Handler) *DistributedTracker {
	t.Helper()
	dt := NewDistributedTracker(NewConnectionTracker(100, 10, 0, nil), nil, "", "",
		DistributedConfig{
			Hostname: "server1", Cluster: newMockCluster(),
			GossipInterval: time.Hour, S3SyncInterval: time.Hour,
			GlobalMaxPerIP: 20, RecipientCacheTTL: 5 * time.Minute,
		}, slog.New(h))
	t.Cleanup(dt.Stop)
	return dt
}

// serveBackend serves be on a loopback listener and returns a client
// connected to it. Both are closed when the test ends.
func serveBackend(t *testing.T, be *Backend) *smtp.Client {
	t.Helper()
	server := smtp.NewServer(be)
	server.Domain = "test.example.com"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })

	client, err := smtp.Dial(ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
