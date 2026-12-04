package main

import (
	"log/slog"
	"net"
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
	freePort := func() int {
		t.Helper()
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().(*net.TCPAddr).Port
	}

	peer, err := cluster.NewCluster(cluster.Config{NodeName: "existing", BindAddr: "127.0.0.1", BindPort: freePort()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Shutdown() })
	existing := newBackend("existing", peer)

	const clientIP = "192.0.2.1"
	if err := existing.DistTracker.TryAcquire(net.JoinHostPort(clientIP, "12345")); err != nil {
		t.Fatalf("record existing connection: %v", err)
	}

	joining, err := initCluster(&config.Config{Cluster: config.ClusterConfig{
		Enabled: true, NodeName: "joining", Addr: "127.0.0.1", Port: freePort(),
		Peers: []string{peer.LocalNode().Address()},
	}}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = joining.Shutdown() })
	backend := newBackend("joining", joining)
	if starter, ok := any(joining).(interface{ Start() }); ok {
		starter.Start()
	}

	local, total, _, byIP := backend.DistTracker.GetGlobalStats()
	if local != 0 || total != 1 || byIP[clientIP] != 1 {
		t.Fatalf("counts immediately after join: local=%d global=%d per-IP=%v, want one peer connection", local, total, byIP)
	}
}
