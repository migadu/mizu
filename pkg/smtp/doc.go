// Package smtp implements a production-ready SMTP relay server with comprehensive
// security and anti-spam features.
//
// # Overview
//
// The smtp package provides the core SMTP protocol implementation for Mizu, a high-performance
// email relay server that accepts emails via SMTP and synchronously forwards them to an
// HTTP backend. The package implements RFC 5321 (SMTP) with STARTTLS support (RFC 3207).
//
// # Architecture
//
// The package uses a two-tier architecture:
//
//	Backend: Creates and manages SMTP sessions, handles connection limits and rate limiting
//	Session: Handles individual SMTP conversations, performs validation and delivery
//
// Each incoming SMTP connection creates a new Session that processes the full email
// lifecycle: HELO → MAIL FROM → RCPT TO → DATA → delivery.
//
// # Message Flow
//
//  1. Connection Acceptance
//     - Check connection limits (global and per-IP)
//     - Check rate limits (multi-dimensional)
//     - Perform reverse DNS lookup
//     - Check DNS blacklists (DNSBL)
//
//  2. SMTP Protocol Handling
//     - HELO/EHLO: Validate hostname
//     - MAIL FROM: Validate sender domain (MX records)
//     - RCPT TO: Accept recipients
//     - DATA: Receive message content
//
//  3. Pre-Delivery Validation
//     - Header validation (From, Date, Message-ID required)
//     - SPF validation (sender IP authorization)
//     - DKIM validation (message signatures)
//     - DMARC validation (alignment checking)
//     - ARC validation (forwarding chain verification)
//
//  4. Synchronous Delivery
//     - Optionally sign with ARC headers
//     - POST email to HTTP backend
//     - Wait for 200/202 response
//     - Send SMTP 250 OK only after successful delivery
//
//  5. Stats and Metrics
//     - Update reputation scores (IP and domain)
//     - Record metrics (Prometheus)
//     - Sync stats across cluster (optional)
//
// # Zero Message Loss
//
// The package guarantees zero message loss by design: the SMTP "250 OK" response
// is sent ONLY after receiving a successful HTTP response from the backend.
// There is no internal queue - delivery is synchronous. If the backend is down,
// the SMTP session returns a temporary failure (4xx), and the sending server
// will retry later.
//
// # DoS Protection
//
// Multiple layers of protection against denial-of-service attacks:
//
//	Connection Limits: Global and per-IP concurrent connection limits
//	Rate Limiting: Fixed windows per multi-dimensional key
//	Distributed Tracking: Cluster-wide limits via gossip protocol
//	Circuit Breaker: Protects backend from being overwhelmed
//
// # Anti-Spam Features
//
//	Reverse DNS (rDNS): Reject IPs without valid PTR records
//	DNS Blacklists: Check against RBL/DNSBL services (Spamhaus, etc.)
//	SPF Validation: Verify sender IP authorization (RFC 7208)
//	DKIM Validation: Verify cryptographic signatures (RFC 6376)
//	DMARC Validation: Enforce sender policies (RFC 7489)
//	ARC Validation: Verify forwarding chains (RFC 8617)
//	Sender MX Validation: Require valid MX records for sender domains
//	Header Validation: Enforce required headers (From, Date, Message-ID)
//
// # Distributed Mode
//
// When cluster mode is enabled, the package can coordinate with peer nodes:
//
//	Connection Tracking: Share connection state via gossip + S3
//	Rate Limiting: Cluster-wide rate limit enforcement
//	Recipient Caching: Cache and gossip delivery 404s for one-recipient
//	  requests; that recipient is refused at RCPT TO until the entry expires,
//	  unless recipient validation accepts it. 403s are never cached
//	Stats Sync: Share reputation data via S3
//
// # Graceful Shutdown
//
// The package supports graceful shutdown with configurable timeout:
//
//  1. Stop accepting new connections (close ShutdownChan)
//  2. Wait for active sessions to complete (ActiveSessionsWg)
//  3. Close listeners
//
// Not every session ends on its own. One does if it goes quiet
// (timeout_seconds, or DataBlockTimeout inside a message body), trickles a
// body (DataPhaseBudget for DATA, the session deadline for a BDAT transfer),
// or sends only commands that start no message body, those go-smtp answers
// itself (NOOP) included (SessionDeadline, restarted by each delivered
// message). A client that keeps delivering keeps its session, by design, and
// so does one that starts message bodies that are refused or fail, one more
// often than every DataPhaseBudget: each moves the session deadline that far
// ahead (open: A8 in docs/security-audit-todo.md). A socket on which no
// session opens is closed after PreSessionTimeout (AcceptLimiter). See
// "Session timeouts" in server.go.
//
// # Thread Safety
//
// All types in this package are designed for concurrent use. The Backend
// can handle multiple sessions simultaneously, and each Session runs in
// its own goroutine with proper synchronization.
//
// # Example Usage
//
// cmd/mizu-server wires every server this way (newSMTPServer,
// runSMTPServerInstance):
//
//	// Create backend
//	backend := &smtp.Backend{
//	    ServerConfig:   serverCfg,
//	    GlobalConfig:   cfg,
//	    Logger:         logger,
//	    HTTPClient:     httpClient,
//	    DNSResolver:    dnsResolver,
//	    // ... other fields
//	}
//
//	// Create SMTP server. ApplyTimeouts is not optional: go-smtp arms the
//	// read deadline itself, and without it a message body is bounded by the
//	// command timeout alone.
//	server := gosmtp.NewServer(backend)
//	server.Domain = "mail.example.com"
//	server.MaxMessageBytes = 10 * 1024 * 1024
//	smtp.ApplyTimeouts(server, 5*time.Minute) // timeout_seconds
//
//	// Count sockets at accept, and close those on which no session opens
//	// within PreSessionTimeout. The limiter wraps the TCP listener, below
//	// any PROXY protocol or TLS listener.
//	ln, err := net.Listen("tcp", ":25")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	ln = smtp.NewAcceptLimiter(ln, maxConnections, maxConnectionsPerIP, nil, logger)
//
//	// Start server
//	if err := server.Serve(ln); err != nil {
//	    log.Fatal(err)
//	}
//
// # Error Handling
//
// The package uses SMTP error codes per RFC 5321:
//
//	421: Service not available (temporary failure, retry later)
//	450: Mailbox unavailable (temporary failure)
//	451: Local error in processing (temporary failure)
//	452: Insufficient system storage (temporary failure)
//	501: Syntax error in parameters
//	502: Command not implemented
//	503: Bad sequence of commands
//	550: Requested action not taken (permanent failure)
//	551: User not local
//	552: Exceeded storage allocation
//	553: Mailbox name not allowed
//	554: Transaction failed
//
// Temporary failures (4xx) cause the sending server to retry.
// Permanent failures (5xx) cause the sending server to bounce the message.
//
// # Panic Recovery
//
// All goroutines use panic recovery to prevent crashes. The concurrency.SafeGo
// helper ensures WaitGroups are properly cleaned up even if a goroutine panics.
package smtp
