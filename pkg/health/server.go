package health

import (
	"cmp"
	"io"

	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"migadu/mizu/pkg/concurrency"
	"migadu/mizu/pkg/logging"
	tlsmgr "migadu/mizu/pkg/tls"
	"net"
	"net/http"
	"sync"
	"time"

	"log/slog"

	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Checker defines an interface for components that can report their health status.
type Checker interface {
	Name() string
	CheckHealth() ComponentStatus
}

// ComponentStatus represents the health of a single component.
type ComponentStatus struct {
	Status  string `json:"status"`
	Details any    `json:"details,omitempty"`
}

// StatsProvider defines an interface for components that can provide statistics
type StatsProvider interface {
	GetStats() any
}

// CacheFlusher defines an interface for components that can flush their caches
type CacheFlusher interface {
	FlushCache() map[string]int
}

// CertRenewer defines an interface for components that can renew TLS certificates
type CertRenewer interface {
	// keyTypes selects which key types to order; none means all of them. The
	// context lets a caller that has gone away stop the work it asked for.
	RenewCertificate(ctx context.Context, domain string, keyTypes ...string) ([]string, error)
}

// IPUnblocker defines an interface for components that can remove IPs from reputation tracking
type IPUnblocker interface {
	RemoveIP(ip string) bool
}

// Server represents the health check HTTP server.
type Server struct {
	listenAddr    string
	logger        *slog.Logger
	statsProvider StatsProvider

	// mu guards the registrations below. The server is started before the
	// SMTP servers exist, and their trackers and limiters register afterwards
	// - while requests may already be arriving.
	mu            sync.RWMutex
	checkers      []Checker
	cacheFlushers []CacheFlusher
	certRenewer   CertRenewer
	ipUnblockers  []IPUnblocker
	acmeHandler   http.Handler

	httpServer      *http.Server
	mux             *http.ServeMux
	healthEnabled   bool   // Serve /health and the admin API (/api/stats, /api/flush-cache, /api/renew-cert, /api/unblock-ip)
	username        string // HTTP Basic Auth username (empty = no auth)
	password        string // HTTP Basic Auth password
	metricsEnabled  bool   // Enable Prometheus metrics endpoint
	metricsPath     string // Metrics endpoint path
	metricsUsername string // Metrics HTTP Basic Auth username (empty = no auth)
	metricsPassword string // Metrics HTTP Basic Auth password
}

// NewServer creates a new health check server.
func NewServer(listenAddr string, logger *slog.Logger, checkers ...Checker) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	return &Server{
		listenAddr: listenAddr,
		logger:     logger,
		checkers:   checkers,
	}
}

// SetStatsProvider registers a stats provider for the /api/stats endpoint
func (s *Server) SetStatsProvider(provider StatsProvider) {
	s.statsProvider = provider
}

// AddCacheFlusher registers a cache flusher for the /api/flush-cache endpoint.
// A flush is dispatched to every registered flusher.
func (s *Server) AddCacheFlusher(flusher CacheFlusher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cacheFlushers = append(s.cacheFlushers, flusher)
}

// flushCaches runs every registered flusher and sums their counts by key.
// ok is false when none is registered.
func (s *Server) flushCaches() (flushed map[string]int, ok bool) {
	s.mu.RLock()
	flushers := append([]CacheFlusher(nil), s.cacheFlushers...)
	s.mu.RUnlock()
	if len(flushers) == 0 {
		return nil, false
	}
	flushed = make(map[string]int)
	for _, f := range flushers {
		for k, n := range f.FlushCache() {
			flushed[k] += n
		}
	}
	return flushed, true
}

// SetCertRenewer registers a certificate renewer for the /api/renew-cert endpoint
func (s *Server) SetCertRenewer(renewer CertRenewer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certRenewer = renewer
}

func (s *Server) getCertRenewer() CertRenewer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.certRenewer
}

// AddIPUnblocker registers an IP unblocker for the /api/unblock-ip endpoint.
// An unblock is dispatched to every registered unblocker.
func (s *Server) AddIPUnblocker(unblocker IPUnblocker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ipUnblockers = append(s.ipUnblockers, unblocker)
}

// removeIP asks every registered unblocker to remove ip. configured is false
// when none is registered; removed is true if any of them held the entry.
func (s *Server) removeIP(ip string) (removed, configured bool) {
	s.mu.RLock()
	unblockers := append([]IPUnblocker(nil), s.ipUnblockers...)
	s.mu.RUnlock()
	for _, u := range unblockers {
		if u.RemoveIP(ip) {
			removed = true
		}
	}
	return removed, len(unblockers) > 0
}

// SetACMEHandler registers an HTTP handler for the ACME challenge. It may be
// called after Start: the route is always present and answers 404 until a
// handler is set.
func (s *Server) SetACMEHandler(handler http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acmeHandler = handler
}

func (s *Server) serveACME(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	handler := s.acmeHandler
	s.mu.RUnlock()
	if handler == nil {
		http.NotFound(w, r)
		return
	}
	handler.ServeHTTP(w, r)
}

// SetHealthEnabled configures whether health endpoints should be registered
func (s *Server) SetHealthEnabled(enabled bool) {
	s.healthEnabled = enabled
}

// SetBasicAuth configures HTTP Basic Authentication for the health endpoint
func (s *Server) SetBasicAuth(username, password string) {
	s.username = username
	s.password = password
	if username != "" {
		s.logger.Info("HTTP Basic Auth enabled for health endpoint")
	}
}

// SetMetricsConfig configures Prometheus metrics endpoint
func (s *Server) SetMetricsConfig(enabled bool, path, username, password string) {
	s.metricsEnabled = enabled
	s.metricsPath = path
	s.metricsUsername = username
	s.metricsPassword = password
	if enabled {
		s.logger.Info("Prometheus metrics endpoint enabled",
			"path", path,
			"auth_enabled", username != "")
	}
}

// basicAuthMiddleware wraps a handler with HTTP Basic Auth
func (s *Server) basicAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return s.basicAuthMiddlewareWithCreds(next, s.username, s.password, "Health Check")
}

// metricsAuthMiddleware wraps a handler with HTTP Basic Auth for metrics endpoint
func (s *Server) metricsAuthMiddleware(next http.Handler) http.Handler {
	return s.basicAuthMiddlewareWithCredsHandler(next, s.metricsUsername, s.metricsPassword, "Metrics")
}

// basicAuthMiddlewareWithCreds creates auth middleware with custom credentials
func (s *Server) basicAuthMiddlewareWithCreds(next http.HandlerFunc, username, password, realm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Skip auth if no username configured
		if username == "" {
			next(w, r)
			return
		}

		// Get credentials from request
		reqUsername, reqPassword, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			s.logger.Warn("Access denied - no credentials provided",
				"remote_addr", r.RemoteAddr,
				"path", r.URL.Path,
				"realm", realm)
			return
		}

		// Use constant-time comparison to prevent timing attacks
		usernameMatch := subtle.ConstantTimeCompare([]byte(reqUsername), []byte(username)) == 1
		passwordMatch := subtle.ConstantTimeCompare([]byte(reqPassword), []byte(password)) == 1

		if !usernameMatch || !passwordMatch {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			s.logger.Warn("Access denied - invalid credentials",
				"remote_addr", r.RemoteAddr,
				"username", reqUsername,
				"path", r.URL.Path,
				"realm", realm)
			return
		}

		// Credentials valid, proceed
		next(w, r)
	}
}

// basicAuthMiddlewareWithCredsHandler creates auth middleware for http.Handler
func (s *Server) basicAuthMiddlewareWithCredsHandler(next http.Handler, username, password, realm string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip auth if no username configured
		if username == "" {
			next.ServeHTTP(w, r)
			return
		}

		// Get credentials from request
		reqUsername, reqPassword, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			s.logger.Warn("Access denied - no credentials provided",
				"remote_addr", r.RemoteAddr,
				"path", r.URL.Path,
				"realm", realm)
			return
		}

		// Use constant-time comparison to prevent timing attacks
		usernameMatch := subtle.ConstantTimeCompare([]byte(reqUsername), []byte(username)) == 1
		passwordMatch := subtle.ConstantTimeCompare([]byte(reqPassword), []byte(password)) == 1

		if !usernameMatch || !passwordMatch {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			s.logger.Warn("Access denied - invalid credentials",
				"remote_addr", r.RemoteAddr,
				"username", reqUsername,
				"path", r.URL.Path,
				"realm", realm)
			return
		}

		// Credentials valid, proceed
		next.ServeHTTP(w, r)
	})
}

// AddChecker registers an additional health checker after the server is created.
// This is useful when components (like per-server connection trackers) are created
// after the health server has been initialized.
func (s *Server) AddChecker(checker Checker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkers = append(s.checkers, checker)
}

// RegisterHandler registers an additional HTTP handler
func (s *Server) RegisterHandler(pattern string, handler http.HandlerFunc) {
	if s.mux != nil {
		s.mux.HandleFunc(pattern, handler)
	}
}

// Start runs the HTTP server in a new goroutine.
func (s *Server) Start() {
	s.mux = http.NewServeMux()

	s.mux.HandleFunc("/.well-known/acme-challenge/", s.serveACME)

	// Register health endpoints only if enabled
	if s.healthEnabled {
		s.mux.HandleFunc("/health", s.basicAuthMiddleware(s.healthHandler))
		s.mux.HandleFunc("/api/stats", s.basicAuthMiddleware(s.statsHandler))
		s.mux.HandleFunc("/api/flush-cache", s.basicAuthMiddleware(s.flushCacheHandler))
		s.mux.HandleFunc("/api/renew-cert", s.basicAuthMiddleware(s.renewCertHandler))
		s.mux.HandleFunc("/api/unblock-ip", s.basicAuthMiddleware(s.unblockIPHandler))
		s.logger.Info("Health endpoints registered", "auth_enabled", s.username != "")
	}

	// Prometheus metrics endpoint (optional, separate from health)
	if s.metricsEnabled {
		metricsPath := s.metricsPath
		if metricsPath == "" {
			metricsPath = "/metrics"
		}
		s.mux.Handle(metricsPath, s.metricsAuthMiddleware(s.metricsHandler()))
		s.logger.Info("Metrics endpoint registered", "path", metricsPath, "auth_enabled", s.metricsUsername != "")
	}

	s.httpServer = &http.Server{
		Addr:     s.listenAddr,
		Handler:  s.mux,
		ErrorLog: logging.NewHTTPErrorLogger(s.logger, "health", s.listenAddr),
		// Timeouts prevent slowloris-style connection exhaustion. WriteTimeout
		// must exceed the 8s health-check collection deadline in healthHandler
		// (it is set as a connection deadline when a request starts and covers
		// handler execution).
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	s.logger.Info(fmt.Sprintf("Starting health/metrics server on %s", s.listenAddr))
	concurrency.SafeGo(s.logger, "health-server", func() {
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.logger.Error("Health/metrics server error", "error", err)
		}
	})
}

// Stop gracefully shuts down the HTTP server.
func (s *Server) Stop(ctx context.Context) {
	if s.httpServer != nil {
		s.logger.Info("Stopping health check server")
		if err := s.httpServer.Shutdown(ctx); err != nil {
			s.logger.Error("Health check server shutdown error", "error", err)
		}
	}
}

// healthHandler is the HTTP handler for the /health endpoint.
func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
	overallStatus := "healthy"
	httpStatusCode := http.StatusOK

	componentStatus := make(map[string]ComponentStatus)

	s.mu.RLock()
	checkers := append([]Checker(nil), s.checkers...)
	s.mu.RUnlock()

	// Create a channel to collect results from concurrent checks.
	// The buffer size is equal to the number of checkers to prevent goroutines from blocking.
	resultsChan := make(chan struct {
		Name   string
		Status ComponentStatus
	}, len(checkers))

	for _, checker := range checkers {
		c := checker // Capture loop variable
		concurrency.SafeGo(s.logger, "health-checker-"+c.Name(), func() {
			status := c.CheckHealth()
			resultsChan <- struct {
				Name   string
				Status ComponentStatus
			}{c.Name(), status}
		})
	}

	// Collect results, but never block forever: a checker that hangs (or
	// panics, in which case SafeGo recovers and never sends a result) must not
	// wedge the whole endpoint. Any checker that misses the deadline is
	// surfaced as unhealthy so the problem is visible.
	received := make(map[string]bool, len(checkers))
	deadline := time.After(8 * time.Second)
collect:
	for i := 0; i < len(checkers); i++ {
		select {
		case res := <-resultsChan:
			received[res.Name] = true
			componentStatus[res.Name] = res.Status
			if res.Status.Status == "unhealthy" {
				overallStatus = "unhealthy" // If any component is unhealthy, the overall status is unhealthy.
			}
		case <-deadline:
			break collect
		}
	}
	for _, checker := range checkers {
		name := checker.Name()
		if received[name] {
			continue
		}
		componentStatus[name] = ComponentStatus{
			Status:  "unhealthy",
			Details: map[string]string{"error": "health check timed out"},
		}
		overallStatus = "unhealthy"
	}

	if overallStatus != "healthy" {
		httpStatusCode = http.StatusServiceUnavailable
	}

	response := map[string]any{
		"status":     overallStatus,
		"components": componentStatus,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatusCode)
	json.NewEncoder(w).Encode(response)
}

// CheckDestination checks if the HTTP destination endpoint is reachable.
type CheckDestination struct {
	URL        string
	Timeout    time.Duration
	httpClient *http.Client
}

// NewCheckDestination creates a new destination health checker.
func NewCheckDestination(url string, timeout time.Duration) *CheckDestination {
	return &CheckDestination{
		URL:     url,
		Timeout: timeout,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// CheckS3Connection checks if the S3 bucket is accessible.
type CheckS3Connection struct {
	S3Client   *s3.Client
	BucketName string
}

// ClusterInfo is the minimal cluster state the cluster health check needs.
type ClusterInfo interface {
	GetLeader() string
	IsLeader() bool
	NumMembers() int
}

// CheckCluster reports cluster membership and which node is the leader.
type CheckCluster struct {
	Cluster ClusterInfo
}

func (c *CheckCluster) Name() string { return "cluster" }

func (c *CheckCluster) CheckHealth() ComponentStatus {
	return ComponentStatus{
		Status: "healthy",
		Details: map[string]any{
			"leader":    c.Cluster.GetLeader(),
			"is_leader": c.Cluster.IsLeader(),
			"members":   c.Cluster.NumMembers(),
		},
	}
}

// NewCheckS3Connection creates a new S3 connection health checker.
func NewCheckS3Connection(s3Client *s3.Client, bucketName string) *CheckS3Connection {
	return &CheckS3Connection{
		S3Client:   s3Client,
		BucketName: bucketName,
	}
}

func (c *CheckS3Connection) Name() string { return "s3_connection" }

func (c *CheckS3Connection) CheckHealth() ComponentStatus {
	if c.S3Client == nil {
		return ComponentStatus{
			Status:  "disabled",
			Details: "S3 client not initialized (local mode?)",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := c.S3Client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(c.BucketName),
	})
	latency := time.Since(start)

	if err != nil {
		// Check if bucket doesn't exist
		var nsk *types.NoSuchBucket
		var ae smithy.APIError
		if errors.As(err, &nsk) || (errors.As(err, &ae) && (ae.ErrorCode() == "NotFound" || strings.Contains(err.Error(), "StatusCode: 404"))) {
			return ComponentStatus{
				Status: "unhealthy",
				Details: map[string]any{
					"error":   fmt.Sprintf("S3 bucket '%s' does not exist", c.BucketName),
					"latency": latency.String(),
				},
			}
		}

		// Other errors
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]any{
				"error":   "failed to check S3 bucket: " + err.Error(),
				"latency": latency.String(),
			},
		}
	}

	return ComponentStatus{
		Status: "healthy",
		Details: map[string]any{
			"bucket":  c.BucketName,
			"latency": latency.String(),
		},
	}
}

func (c *CheckDestination) Name() string { return "destination" }

func (c *CheckDestination) CheckHealth() ComponentStatus {
	// Perform HEAD request to check if endpoint is reachable
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "HEAD", c.URL, nil)
	if err != nil {
		return ComponentStatus{
			Status:  "unhealthy",
			Details: map[string]string{"error": "failed to create request: " + err.Error()},
		}
	}

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	latency := time.Since(start)

	if err != nil {
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]any{
				"error":   "destination unreachable: " + err.Error(),
				"latency": latency.String(),
			},
		}
	}
	defer resp.Body.Close()

	// Accept any non-5xx status code (destination might return 404/405 for HEAD, that's ok)
	if resp.StatusCode >= 500 {
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]any{
				"error":       fmt.Sprintf("destination returned %d", resp.StatusCode),
				"status_code": resp.StatusCode,
				"latency":     latency.String(),
			},
		}
	}

	// Warn if latency is high
	status := "healthy"
	if latency > 2*time.Second {
		status = "degraded"
	}

	return ComponentStatus{
		Status: status,
		Details: map[string]any{
			"status_code": resp.StatusCode,
			"latency":     latency.String(),
		},
	}
}

// CheckTLSCertificate checks if TLS certificate is valid and not expiring soon.
type CheckTLSCertificate struct {
	ServerName    string        // per-server identifier, keeps component names unique
	DialAddr      string        // local listener address to connect to (host:port)
	SNI           string        // server name for SNI + cert verification (the cert hostname)
	WarnThreshold time.Duration // Warn if cert expires within this duration
}

// NewCheckTLSCertificate creates a new TLS certificate health checker.
func NewCheckTLSCertificate(serverName, dialAddr, sni string, warnThreshold time.Duration) *CheckTLSCertificate {
	return &CheckTLSCertificate{
		ServerName:    serverName,
		DialAddr:      dialAddr,
		SNI:           sni,
		WarnThreshold: warnThreshold,
	}
}

func (c *CheckTLSCertificate) Name() string { return "tls_certificate:" + c.ServerName }

func (c *CheckTLSCertificate) CheckHealth() ComponentStatus {
	// Probe this node's own listener (DialAddr) but send/verify the hostname
	// via SNI so the correct cert is selected and fully validated. A bounded
	// dialer timeout is essential: without it a filtered port or stalled
	// handshake blocks the whole /health handler (which waits on every
	// checker) until the OS connect timeout (~75s), causing clients to time out.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", c.DialAddr, &tls.Config{
		ServerName: c.SNI,
	})
	if err != nil {
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]string{
				"error": "failed to connect for certificate check: " + err.Error(),
			},
		}
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ComponentStatus{
			Status:  "unhealthy",
			Details: map[string]string{"error": "no certificates found"},
		}
	}

	// Check the first certificate (leaf certificate)
	cert := certs[0]
	now := time.Now()

	// Check if certificate is expired
	if now.After(cert.NotAfter) {
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]any{
				"error":      "certificate expired",
				"expired_at": cert.NotAfter.Format(time.RFC3339),
				"days_ago":   int(now.Sub(cert.NotAfter).Hours() / 24),
			},
		}
	}

	// Check if certificate is not yet valid
	if now.Before(cert.NotBefore) {
		return ComponentStatus{
			Status: "unhealthy",
			Details: map[string]any{
				"error":      "certificate not yet valid",
				"valid_from": cert.NotBefore.Format(time.RFC3339),
			},
		}
	}

	timeUntilExpiry := cert.NotAfter.Sub(now)
	daysUntilExpiry := int(timeUntilExpiry.Hours() / 24)

	// Warn if expiring soon
	status := "healthy"
	if timeUntilExpiry < c.WarnThreshold {
		status = "degraded"
	}

	return ComponentStatus{
		Status: status,
		Details: map[string]any{
			"subject":           cert.Subject.CommonName,
			"issuer":            cert.Issuer.CommonName,
			"valid_from":        cert.NotBefore.Format(time.RFC3339),
			"valid_until":       cert.NotAfter.Format(time.RFC3339),
			"days_until_expiry": daysUntilExpiry,
		},
	}
}

// statsHandler handles /api/stats requests
func (s *Server) statsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.statsProvider == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{
			"ips":     map[string]any{},
			"domains": map[string]any{},
			"summary": map[string]any{
				"total_ips":         0,
				"total_domains":     0,
				"blocked_ips":       0,
				"total_connections": 0,
				"total_messages":    0,
				"accepted_messages": 0,
				"rejected_messages": 0,
			},
		})
		return
	}

	stats := s.statsProvider.GetStats()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(stats)
}

// flushCacheHandler handles /api/flush-cache requests
func (s *Server) flushCacheHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	flushed, ok := s.flushCaches()
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		json.NewEncoder(w).Encode(map[string]any{
			"status":  "error",
			"error":   "Cache flushing not configured",
			"message": "Server does not have cache flushing capability enabled",
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "success",
		"message": "Caches flushed successfully",
		"flushed": flushed,
	})
}

// renewCertTimeout covers a synchronous renewal: autocert allows each of the two
// orders (ECDSA, RSA) up to five minutes. Normally both finish in well under one.
const renewCertTimeout = 11 * time.Minute

// renewCertHandler handles /api/renew-cert requests
func (s *Server) renewCertHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	certRenewer := s.getCertRenewer()
	if certRenewer == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "error",
			"error":  "Certificate renewal not configured (TLS manager not available)",
		})
		return
	}

	// Each field may come from the query or the body, and the query wins per
	// field: taking both would ask for the same key type twice, and each ask is
	// an order against the duplicate-certificate limit. The body is read
	// whichever way the domain arrived - reading it only when the query had no
	// domain silently dropped a key_type sent in the body alongside a domain in
	// the URL, and ordered both key types.
	var body struct {
		Domain  string `json:"domain"`
		KeyType string `json:"key_type"`
	}
	if r.Body != nil {
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body)
	}
	domain := cmp.Or(r.URL.Query().Get("domain"), body.Domain)
	keyType := cmp.Or(r.URL.Query().Get("key_type"), body.KeyType)

	var keyTypes []string
	if keyType != "" {
		keyTypes = append(keyTypes, keyType)
	}
	if domain == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "error",
			"error":  "domain parameter is required",
		})
		return
	}

	// The renewal runs to completion before answering, so the caller gets the
	// CA's verdict (a rate limit, a failed validation) instead of a promise. That
	// outlasts the server's WriteTimeout, which exists for slow clients.
	// Both deadlines: the write one so the answer can still be delivered, and the
	// read one because the server's ReadTimeout otherwise bounds the whole
	// request once anything reads from the connection — which would cancel
	// r.Context() mid-order and abandon a certificate the CA has already issued.
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(renewCertTimeout)); err != nil {
		s.logger.Warn("Cannot extend write deadline for certificate renewal", "error", err)
	}
	if err := controller.SetReadDeadline(time.Now().Add(renewCertTimeout)); err != nil {
		s.logger.Warn("Cannot extend read deadline for certificate renewal", "error", err)
	}

	s.logger.Info("Certificate renewal requested", "domain", domain, "key_types", keyTypes)
	// r.Context() is cancelled when the client disconnects, which is what an
	// operator's Ctrl-C looks like from here.
	renewed, err := certRenewer.RenewCertificate(r.Context(), domain, keyTypes...)
	if err != nil && len(renewed) > 0 {
		// Everything asked for was issued and stored, but this node could not
		// load it. That is not the same as a key type failing to issue, and an
		// operator told the wrong one would retry and spend the CA's budget.
		status := "partial"
		if errors.Is(err, tlsmgr.ErrNotInService) {
			status = "stored"
		}

		s.logger.Error("Certificate renewal incomplete", "domain", domain, "status", status, "renewed", renewed, "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{
			"status":  status,
			"error":   err.Error(),
			"renewed": renewed,
		})
		return
	}
	if err != nil {
		s.logger.Error("Certificate renewal failed", "domain", domain, "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "success",
		"message": fmt.Sprintf("New certificate for %s issued, stored and in service", domain),
		"renewed": renewed,
	})
}

// unblockIPHandler handles /api/unblock-ip requests
func (s *Server) unblockIPHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	configured := len(s.ipUnblockers) > 0
	s.mu.RUnlock()
	if !configured {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "error",
			"error":  "IP unblocking not configured",
		})
		return
	}

	// Parse IP from query param (precedence) or JSON body
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		var body struct {
			IP string `json:"ip"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil && err != io.EOF {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{
					"status": "error",
					"error":  "malformed request body",
				})
				return
			}
			ip = body.IP
		}
	}
	// A plain address unblocks that IP; CIDR notation (e.g. "203.0.113.0/24")
	// lifts a subnet block from the auth rate limiter.
	valid := net.ParseIP(ip) != nil
	if !valid && strings.Contains(ip, "/") {
		_, _, err := net.ParseCIDR(ip)
		valid = err == nil
	}
	if !valid {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "error",
			"error":  "valid ip or CIDR parameter is required",
		})
		return
	}

	removed, _ := s.removeIP(ip)

	// Log the admin action
	s.logger.Info("IP unblock requested",
		"ip", ip,
		"removed", removed,
		"remote_addr", r.RemoteAddr,
	)

	w.Header().Set("Content-Type", "application/json")
	msg := fmt.Sprintf("IP %s removed from reputation tracker", ip)
	if !removed {
		msg = fmt.Sprintf("IP %s was not tracked", ip)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "success",
		"removed": removed,
		"message": msg,
	})
}

// metricsHandler returns the Prometheus metrics handler
func (s *Server) metricsHandler() http.Handler {
	return promhttp.Handler()
}
