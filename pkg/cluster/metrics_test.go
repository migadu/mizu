package cluster

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/metrics"
)

func TestClusterMemberGaugeTracksMembership(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	first, err := NewCluster(Config{NodeName: "metrics-first", BindAddr: "127.0.0.1", BindPort: 18021, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Shutdown() })
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{Name: "cluster_members_total"})
	first.SetMetrics(&metrics.Metrics{ClusterMembers: gauge})
	if got := testutil.ToFloat64(gauge); got != 1 {
		t.Errorf("member count after attaching metrics = %v, want 1", got)
	}

	second, err := NewCluster(Config{
		NodeName: "metrics-second", BindAddr: "127.0.0.1", BindPort: 18026, Logger: logger,
		Peers: []string{first.LocalNode().Address()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Shutdown() })
	waitForGauge := func(want float64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := testutil.ToFloat64(gauge)
			if got == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("member gauge = %v, want %v (memberlist reports %d)", got, want, first.NumMembers())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitForGauge(2)
	if err := second.Shutdown(); err != nil {
		t.Fatal(err)
	}
	waitForGauge(1)
}
