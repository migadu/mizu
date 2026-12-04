package smtp

import (
	"fmt"
	"log/slog"
	"testing"
	"time"
)

func TestRateLimiterKeepsWindowsWithinCapacity(t *testing.T) {
	const capacity = 100_000
	now := time.Now()
	rl := &RateLimiter{
		enabled: true,
		dimensions: []dimensionTracker{{
			name: "sender", keys: []string{"FROM"}, limit: 5, window: time.Hour,
		}},
		windows: make(map[string]*connectionWindow, capacity),
		logger:  slog.New(slog.DiscardHandler),
	}
	for i := range capacity {
		rl.windows[fmt.Sprintf("sender|FROM:sender-%d@example.test", i)] = &connectionWindow{
			windowStart: now, lastUpdate: now.Add(-time.Minute), localCount: 1,
		}
	}

	const sender = "next@example.test"
	if err := rl.CheckRateLimit(SessionContext{From: sender}); err != nil {
		t.Fatal(err)
	}
	if len(rl.windows) > capacity {
		t.Errorf("stored %d windows, capacity %d", len(rl.windows), capacity)
	}
	if window := rl.windows["sender|FROM:"+sender]; window == nil || window.localCount != 1 {
		t.Errorf("first connection did not create a local window: %+v", window)
	}
}

func TestRateLimiterKeepsKnownPeerContributionsAtCapacity(t *testing.T) {
	const capacity = 8
	now := time.Now()
	const key = "sender|FROM:regular@example.test"
	window := &connectionWindow{windowStart: now, lastUpdate: now, peerCounts: make(map[string]peerContribution)}
	rl := &RateLimiter{
		gossipEnabled: true,
		windows:       map[string]*connectionWindow{key: window},
		logger:        slog.New(slog.DiscardHandler),
	}
	report := func(node string, count int) {
		rl.MergeGossipData([]RateLimitData{{
			NodeID: node, CompositeKey: key, Count: count, WindowStart: now, ReportedAt: now,
		}})
	}

	for i := range capacity {
		report(fmt.Sprintf("mail-%d.example.test", i), 1)
	}
	report("mail-0.example.test", 2)
	report("mail-new.example.test", 1)
	if len(window.peerCounts) != capacity || window.peerCount != capacity+1 {
		t.Errorf("stored %d contributions with sum %d, want %d with sum %d", len(window.peerCounts), window.peerCount, capacity, capacity+1)
	}
}

func TestDistributedTrackerKeepsCurrentPeersAtCapacity(t *testing.T) {
	const capacity = 8
	now := time.Now()
	dt := &DistributedTracker{
		hostname:        "local.example.test",
		peerConnections: make(map[string]*PeerConnectionState, capacity),
		logger:          slog.New(slog.DiscardHandler),
	}
	for i := range capacity {
		hostname := fmt.Sprintf("mail-%d.example.test", i)
		dt.peerConnections[hostname] = &PeerConnectionState{Hostname: hostname, UpdatedAt: now}
	}

	report := func(hostname string, count int) {
		dt.mergeConnectionSnapshot(ConnectionSnapshot{
			Hostname: hostname, Timestamp: now, Connections: map[string]int{"192.0.2.5": count},
		})
	}
	report("mail-0.example.test", 2)
	report("mail-new.example.test", 1)
	if len(dt.peerConnections) != capacity {
		t.Errorf("stored %d peers, capacity %d", len(dt.peerConnections), capacity)
	}
	if got := dt.peerConnections["mail-0.example.test"].TotalCount; got != 2 {
		t.Errorf("current peer count = %d, want 2", got)
	}
}
