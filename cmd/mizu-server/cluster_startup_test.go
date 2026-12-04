package main

import (
	"log/slog"
	"net"
	"strings"
	"testing"

	"migadu/mizu/pkg/cluster"
	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/smtp"
)

func TestClusterStartupImportsPeerConnectionState(t *testing.T) {
	t.Setenv("CLUSTER_SECRET_KEY", "")
	logger := slog.New(slog.DiscardHandler)

	newBackend := func(name string, manager *cluster.Cluster) *smtp.Backend {
		t.Helper()
		cfg := &config.Config{
			Local:   true,
			Cluster: config.ClusterConfig{Enabled: true, NodeName: name},
		}
		server := &config.ServerConfig{Name: "mx"}
		server.Distributed.Enabled = true
		// A long interval isolates the initial push/pull from periodic gossip.
		server.Distributed.GossipIntervalSeconds = 3600
		backend := createServerBackend(server, cfg, nil, nil, nil, nil, nil, nil, manager, nil, logger)
		t.Cleanup(func() {
			backend.DistTracker.Stop()
			backend.ConnTracker.Stop()
		})
		return backend
	}
	newNode := func(create func(port int) (*cluster.Cluster, error)) *cluster.Cluster {
		t.Helper()
		for attempt := 0; attempt < 10; attempt++ {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			listener.Close()
			node, err := create(port)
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

	peer := newNode(func(port int) (*cluster.Cluster, error) {
		return cluster.NewCluster(cluster.Config{NodeName: "existing", BindAddr: "127.0.0.1", BindPort: port})
	})
	existing := newBackend("existing", peer)

	const clientIP = "192.0.2.1"
	if err := existing.DistTracker.TryAcquire(net.JoinHostPort(clientIP, "12345")); err != nil {
		t.Fatalf("record existing connection: %v", err)
	}

	joining := newNode(func(port int) (*cluster.Cluster, error) {
		return initCluster(&config.Config{Cluster: config.ClusterConfig{
			Enabled: true, NodeName: "joining", Addr: "127.0.0.1", Port: port,
			Peers: []string{peer.LocalNode().Address()},
		}}, logger)
	})
	backend := newBackend("joining", joining)
	joining.Start()

	local, total, _, byIP := backend.DistTracker.GetGlobalStats()
	if local != 0 || total != 1 || byIP[clientIP] != 1 {
		t.Fatalf("counts immediately after join: local=%d global=%d per-IP=%v, want one peer connection", local, total, byIP)
	}
}
