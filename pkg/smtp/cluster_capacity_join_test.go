package smtp

import (
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"migadu/mizu/pkg/cluster"
)

func TestDistributedTrackerReadsMembershipDuringJoin(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	startNode := func(cfg cluster.Config) *cluster.Cluster {
		t.Helper()
		for range 10 {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			cfg.BindPort = listener.Addr().(*net.TCPAddr).Port
			listener.Close()
			cfg.BindAddr = "127.0.0.1"

			node, err := cluster.NewCluster(cfg)
			if err == nil {
				t.Cleanup(func() { _ = node.Shutdown() })
				return node
			}
			if !strings.Contains(err.Error(), "address already in use") {
				t.Fatal(err)
			}
		}
		t.Fatal("could not bind a cluster port")
		return nil
	}

	existing := startNode(cluster.Config{NodeName: "existing"})
	existingTracker := NewDistributedTracker(NewConnectionTracker(10, 10, 0, logger), nil, "", "",
		DistributedConfig{Hostname: "existing", Cluster: existing}, logger)
	t.Cleanup(existingTracker.Stop)

	joiningTracker := NewDistributedTracker(NewConnectionTracker(10, 10, 0, logger), nil, "", "",
		DistributedConfig{Hostname: "joining"}, logger)
	t.Cleanup(joiningTracker.Stop)
	const ip = "192.0.2.5"
	if err := joiningTracker.TryAcquire(net.JoinHostPort(ip, "12345")); err != nil {
		t.Fatal(err)
	}
	joining := startNode(cluster.Config{NodeName: "joining", Peers: []string{existing.LocalNode().Address()}, StateDelegate: joiningTracker})
	if got := joining.NumMembers(); got != 2 {
		t.Fatalf("joining node sees %d members, want 2", got)
	}

	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		_, total, _, byIP := existingTracker.GetGlobalStats()
		if total == 1 && byIP[ip] == 1 {
			return
		}
	}
	t.Fatal("existing tracker did not merge the joining member's connection state")
}
