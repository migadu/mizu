package tests

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/stats"
)

// TestStatsIntegration tests the stats system integration
func TestStatsIntegration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	statsMgr := stats.NewManager(
		true,
		1*time.Hour,
		"test-host",
		false,
		1*time.Minute,
		nil,
		0, // maxIPEntries (unlimited for test)
		0, // maxSrvDomainEntries (unlimited for test)
		0, // bufferSize (use default)
		logger,
	)
	statsMgr.Start()
	defer statsMgr.Stop()

	t.Run("GoodIPBehavior", func(t *testing.T) {
		// Test IP reputation tracking with good behavior
		goodIP := "192.168.1.100"
		for i := 0; i < 15; i++ {
			statsMgr.RecordConnection(goodIP, true)
			statsMgr.RecordMailFrom("good.com")
			statsMgr.RecordHamDelivery(goodIP, 1)
		}

		shouldDeny, reputation := statsMgr.CheckIPReputation(goodIP)
		t.Logf("Good IP: shouldDeny=%v, reputation=%f", shouldDeny, reputation)

		// Good IP should not be denied
		if shouldDeny {
			t.Errorf("good IP should not be denied (reputation: %f)", reputation)
		}
	})

	t.Run("MixedIPBehavior", func(t *testing.T) {
		// Test that stats manager tracks various events without errors
		testIP := "192.168.1.1"
		testDomain := "test.com"

		// Record various events
		statsMgr.RecordConnection(testIP, true)
		statsMgr.RecordConnection(testIP, false) // No rDNS
		statsMgr.RecordMailFrom(testDomain)
		statsMgr.RecordInvalidRecipient(testIP)
		statsMgr.RecordSpoofingAttempt(testIP)
		statsMgr.RecordDMARCFailure(testIP)
		statsMgr.RecordJunkMessage(testIP)
		statsMgr.RecordHamDelivery(testIP, 1)

		// Check that reputation can be queried (may be 0 due to insufficient data, that's okay)
		_, ipRep := statsMgr.CheckIPReputation(testIP)
		t.Logf("Test IP reputation: %f", ipRep)
	})

	// Final verification that the manager is not nil
	if statsMgr == nil {
		t.Error("stats manager should not be nil")
	}

	t.Log("Stats integration test completed successfully")
}

// TestConfigIntegration tests configuration loading and validation
func TestConfigIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "test-config.toml")

	configContent := `
local = true

[[server]]
name = "test-relay"
type = "relay"
listen_addr = ":2525"
hostname = "mail.test.com"

[server.delivery]
max_retry_attempts = 1
http_timeout_seconds = 5
`

	err := os.WriteFile(configPath, []byte(configContent), 0644)
	if err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg, err := config.LoadConfig([]string{"--config", configPath})
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validation failed: %v", err)
	}

	if len(cfg.Servers) != 1 {
		t.Fatalf("len(Servers) = %d; want 1", len(cfg.Servers))
	}
	server := cfg.Servers[0]
	if server.ListenAddr != ":2525" {
		t.Errorf("Server.ListenAddr = %s; want :2525", server.ListenAddr)
	}
	if server.Hostname != "mail.test.com" {
		t.Errorf("Server.Hostname = %s; want mail.test.com", server.Hostname)
	}

	if !cfg.Local {
		t.Error("Local should be true")
	}

	t.Log("Config integration test completed successfully")
}

// TestComponentsIntegration tests that all major components can be initialized together
func TestComponentsIntegration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Create config
	cfg := config.DefaultConfig()
	cfg.Local = true
	cfg.Stats.Enabled = true
	cfg.Stats.RetentionSeconds = 3600 // 1 hour

	// Initialize stats manager
	statsMgr := stats.NewManager(
		cfg.Stats.Enabled,
		time.Duration(cfg.Stats.RetentionSeconds)*time.Second,
		"test-host",
		false,
		1*time.Minute,
		nil,
		0, // maxIPEntries (unlimited for test)
		0, // maxSrvDomainEntries (unlimited for test)
		0, // bufferSize (use default)
		logger,
	)
	statsMgr.Start()
	defer statsMgr.Stop()

	// Verify components work together
	// Record some activity
	testIP := "192.168.1.1"
	testDomain := "test.com"

	statsMgr.RecordConnection(testIP, true)
	statsMgr.RecordMailFrom(testDomain)
	statsMgr.RecordHamDelivery(testIP, 1)

	shouldDeny, _ := statsMgr.CheckIPReputation(testIP)
	if shouldDeny {
		t.Error("IP should not be denied after single good delivery")
	}

	t.Log("All components initialized and working together successfully")
}
