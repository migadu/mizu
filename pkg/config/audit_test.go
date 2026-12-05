package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit B12 (docs/security-audit-todo.md): Validate returned early in local
// mode, before the cluster block, while the server still started the cluster
// when cluster.enabled was set. A node run with --local therefore accepted
// unauthenticated, unencrypted gossip - block, unblock and rate-limit state
// from anyone who could reach the gossip port.
func TestAudit_LocalModeStillRequiresClusterSecretKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Local = true
	cfg.Servers = []ServerConfig{auditTestServer()}
	cfg.Cluster.Enabled = true
	cfg.Cluster.Addr = "192.0.2.10:7946"

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "secret_key") {
		t.Fatalf("local mode with cluster enabled and no secret key: Validate() = %v, want a secret_key error", err)
	}

	cfg.Cluster.SecretKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("local mode with a valid cluster key must validate: %v", err)
	}
}

// Local mode without clustering is the normal development setup and must keep
// working with no further configuration.
func TestAudit_LocalModeWithoutClusterNeedsNothing(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Local = true
	cfg.Servers = []ServerConfig{auditTestServer()}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("plain local mode must validate: %v", err)
	}
}

func auditTestServer() ServerConfig {
	return ServerConfig{
		Name:       "test-server",
		Type:       "relay",
		ListenAddr: ":2525",
		Hostname:   "test.example.com",
		Delivery: DeliveryConfig{
			URL:                "https://test.example.com",
			AuthToken:          "test-token",
			MaxRetryAttempts:   3,
			HTTPTimeoutSeconds: 30,
		},
	}
}

// C19: negative values were accepted where only "0 = default" and positive
// numbers make sense. half_open_max_calls = -1 slipped past the "== 0 means
// default" check and wedged the breaker in half-open for good (0 < -1 is never
// true); a negative dns.timeout_seconds made every MX lookup time out, which
// the sender-domain check treats as a pass.
func TestAudit_NegativeTimeoutsAndThresholdsAreRejected(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"half_open_max_calls":   func(c *Config) { c.Servers[0].Delivery.CircuitBreaker.HalfOpenMaxCalls = -1 },
		"failure_threshold":     func(c *Config) { c.Servers[0].Delivery.CircuitBreaker.FailureThreshold = -1 },
		"success_threshold":     func(c *Config) { c.Servers[0].Delivery.CircuitBreaker.SuccessThreshold = -1 },
		"breaker timeout":       func(c *Config) { c.Servers[0].Delivery.CircuitBreaker.TimeoutSeconds = -1 },
		"reset_timeout_seconds": func(c *Config) { c.Servers[0].Delivery.CircuitBreaker.ResetTimeoutSeconds = -1 },
		"dns.timeout_seconds":   func(c *Config) { c.DNS.TimeoutSeconds = -1 },
	} {
		cfg := DefaultConfig()
		cfg.Local = true
		cfg.Servers = []ServerConfig{auditTestServer()}
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s = -1 was accepted", name)
		}
	}
}

// cluster_sync_enabled, sync_blocks and sync_failure_counts stay off unless the
// config sets them, with the cluster enabled too: their comments promised
// true, which nothing applied. Each failed AUTH gossips about two events, so
// the sync stays opt-in. The generated example sets all three.
func TestAudit_ClusterSyncIsOffUnlessSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(`
[cluster]
enabled = true
addr = "192.0.2.10:7946"
secret_key = "`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"

[storage]
backend = "filesystem"
filesystem_path = "`+filepath.Join(dir, "spool")+`"

[[server]]
name = "submission"
type = "submission"
listen_addr = ":587"
hostname = "mail.example.com"

[server.tls]
enabled = true
mode = "starttls"

[server.auth]
enabled = true
required = true
url = "https://auth.example.com/check"

[server.auth.rate_limit]
enabled = true

[server.delivery]
url = "https://delivery.example.com/email"
auth_token = "test-token"
max_retry_attempts = 3
http_timeout_seconds = 30
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rl := cfg.Servers[0].Auth.RateLimit
	if !cfg.Cluster.Enabled || !rl.Enabled {
		t.Fatalf("cluster enabled %v, auth rate limit enabled %v: the test needs both", cfg.Cluster.Enabled, rl.Enabled)
	}
	if rl.ClusterSyncEnabled || rl.SyncBlocks || rl.SyncFailureCounts {
		t.Errorf("not set: cluster_sync_enabled %v, sync_blocks %v, sync_failure_counts %v; want all off",
			rl.ClusterSyncEnabled, rl.SyncBlocks, rl.SyncFailureCounts)
	}

	example := filepath.Join(dir, "config.toml.example")
	if err := SaveExample(example); err != nil {
		t.Fatal(err)
	}
	if cfg, err = LoadConfig([]string{"--config", example}); err != nil {
		t.Fatal(err)
	}
	if rl := cfg.Servers[0].Auth.RateLimit; !rl.ClusterSyncEnabled || !rl.SyncBlocks || !rl.SyncFailureCounts {
		t.Errorf("generated example: cluster_sync_enabled %v, sync_blocks %v, sync_failure_counts %v; want all three set",
			rl.ClusterSyncEnabled, rl.SyncBlocks, rl.SyncFailureCounts)
	}
}
