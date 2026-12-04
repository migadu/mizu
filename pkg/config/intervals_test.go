package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerGossipIntervals(t *testing.T) {
	const baseConfig = `
local = true

[[server]]
name = "test-relay"
type = "relay"
listen_addr = ":2525"

[server.delivery]
max_retry_attempts = 1
http_timeout_seconds = 5
`
	tests := []struct {
		name        string
		rateLimit   string
		distributed string
		want        [3]int
		wantErr     string
	}{
		{name: "omitted", want: [3]int{5, 5, 30}},
		{
			name:        "zero",
			rateLimit:   "gossip_interval_seconds = 0",
			distributed: "gossip_interval_seconds = 0\ns3_sync_interval_seconds = 0",
			want:        [3]int{5, 5, 30},
		},
		{
			name:        "explicit positive",
			rateLimit:   "gossip_interval_seconds = 3",
			distributed: "gossip_interval_seconds = 7\ns3_sync_interval_seconds = 45",
			want:        [3]int{3, 7, 45},
		},
		{
			name:      "negative rate limit gossip",
			rateLimit: "gossip_interval_seconds = -1",
			wantErr:   "rate_limit.gossip_interval_seconds",
		},
		{
			name:        "negative distributed gossip",
			distributed: "gossip_interval_seconds = -1",
			wantErr:     "distributed.gossip_interval_seconds",
		},
		{
			name:        "negative S3 sync",
			distributed: "s3_sync_interval_seconds = -1",
			wantErr:     "distributed.s3_sync_interval_seconds",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mizu.toml")
			contents := baseConfig + `
[server.rate_limit]
enabled = true
gossip_enabled = true
` + tt.rateLimit + `
[[server.rate_limit.dimensions]]
name = "ip"
keys = ["ip"]
limit = 10

[server.distributed]
enabled = true
recipient_cache_ttl_seconds = 60
` + tt.distributed
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig([]string{"--config", path})
			if err != nil {
				t.Fatal(err)
			}
			err = cfg.Validate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Validate() = %v, want an error for %s", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			srv := cfg.Servers[0]
			got := [3]int{
				srv.RateLimit.GossipIntervalSeconds,
				srv.Distributed.GossipIntervalSeconds,
				srv.Distributed.S3SyncIntervalSeconds,
			}
			if got != tt.want {
				t.Errorf("intervals (rate limit gossip, distributed gossip, S3 sync) = %v seconds, want %v", got, tt.want)
			}
		})
	}
}
