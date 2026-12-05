package cluster

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/memberlist"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Review of PR #29, follow-up to B9 (docs/security-audit-todo.md): a snapshot
// that fits a UDP packet waits on the gossip queue, a larger one goes straight
// to every member over TCP. A small snapshot still queued or in flight could
// arrive after a newer large one, and the receiving handler (the rate
// limiter's MergeGossipData, say) replaces the peer's whole contribution with
// whichever arrived last - so it counted stale numbers until the next tick.

// snapshot is a snapshot of kind for server "mx" as it arrives from node.
func snapshot(t *testing.T, kind MessageType, node string, seq int64, payload string) []byte {
	t.Helper()
	return wireMessage{Type: kind, Scope: "mx", Node: node, Seq: seq, Payload: json.RawMessage(payload)}.bytes(t)
}

func TestAudit_OlderSnapshotArrivingLateIsDropped(t *testing.T) {
	c := offlineCluster(nil)
	got := &payloads{}
	c.Scoped("mx").RegisterRateLimitHandler(got.add)
	c.Scoped("mx").RegisterConnectionStateHandler(got.add)
	c.Scoped("submission").RegisterRateLimitHandler(got.add)

	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 100, `"b100"`))       // older, arrived late
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200 again"`)) // a retransmission
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 300, `"b300"`))
	// Another server on the same sender: one sequence source numbers both, so
	// its 400 must not hold back mx's 350.
	c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "submission", Node: "node-b", Seq: 400,
		Payload: json.RawMessage(`"b400 submission"`)}.bytes(t))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 350, `"b350"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-c", 100, `"c100"`))            // another sender
	c.NotifyMsg(snapshot(t, MessageTypeConnectionState, "node-b", 100, `"conn b100"`)) // another type
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 0, `"b without seq"`))     // a peer on an older build
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "", 50, `"no sender"`))              // cannot be ordered,
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "", 40, `"no sender, lower seq"`))   // so is not

	want := []string{`"b200"`, `"b300"`, `"b400 submission"`, `"b350"`, `"c100"`, `"conn b100"`,
		`"b without seq"`, `"no sender"`, `"no sender, lower seq"`}
	if g := got.list(); !slices.Equal(g, want) {
		t.Errorf("handler saw %v, want %v", g, want)
	}
}

// The same, end to end: what send puts on the wire and what NotifyMsg makes of
// it. Snapshots carry the sender's name and an increasing sequence number;
// events carry no sequence number and are never dropped.
func TestAudit_SnapshotsAreOrderedAndEventsAreNot(t *testing.T) {
	a := soloCluster(t, "node-a")
	s := a.Scoped("mx")

	before := time.Now().UnixNano()
	if err := s.BroadcastRateLimit([]byte(`["older"]`)); err != nil {
		t.Fatal(err)
	}
	older := drain(t, a, 1)[0]
	if err := s.BroadcastRateLimit([]byte(`["newer"]`)); err != nil {
		t.Fatal(err)
	}
	newer := drain(t, a, 1)[0]
	for i, e := range []string{`{"event":1}`, `{"event":2}`} {
		if err := s.BroadcastAuthRateLimit("BLOCK_IP 192.0.2."+itoa(i+1), PriorityHigh, []byte(e)); err != nil {
			t.Fatal(err)
		}
	}
	events := drain(t, a, 2)

	o, n := decodeWire(t, older), decodeWire(t, newer)
	if o.Node != "node-a" || n.Node != "node-a" {
		t.Errorf("snapshots name their sender %q and %q, want node-a", o.Node, n.Node)
	}
	if o.Seq <= 0 || n.Seq <= o.Seq {
		t.Errorf("snapshot seqs %d then %d, want positive and increasing", o.Seq, n.Seq)
	}
	// Taken from the wall clock: a node restarted before its peers noticed it
	// was gone (so they never forgot its last seq) starts above that seq,
	// unless its clock was set back across the restart. A counter would start
	// at 1, and its snapshots would be dropped.
	if o.Seq < before {
		t.Errorf("first snapshot seq %d is below the wall clock it was sent at (%d)", o.Seq, before)
	}
	for _, e := range events {
		if w := decodeWire(t, e); w.Node != "node-a" || w.Seq != 0 {
			t.Errorf("event carries node %q seq %d, want node-a and no seq", w.Node, w.Seq)
		}
	}

	r := offlineCluster(nil)
	got := &payloads{}
	r.Scoped("mx").RegisterRateLimitHandler(got.add)
	r.Scoped("mx").RegisterAuthRateLimitHandler(got.add)

	r.NotifyMsg(newer) // sent over TCP
	r.NotifyMsg(older) // its UDP copy, overtaken
	r.NotifyMsg(events[1])
	r.NotifyMsg(events[0])
	r.NotifyMsg(events[0]) // an event is applied however it arrives

	g := got.list()
	if len(g) != 4 || g[0] != `["newer"]` || slices.Contains(g, `["older"]`) {
		t.Errorf("handler saw %v, want the newer snapshot and three events", g)
	}
}

func TestAudit_NodeLeavingForgetsItsSnapshotOrder(t *testing.T) {
	c := offlineCluster(nil)
	got := &payloads{}
	c.Scoped("mx").RegisterRateLimitHandler(got.add)

	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-c", 200, `"c200"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 100, `"b100"`)) // older: dropped
	c.NotifyLeave(&memberlist.Node{Name: "node-b"})
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 100, `"b100 after leave"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-c", 100, `"c100"`)) // node-c did not leave

	want := []string{`"b200"`, `"c200"`, `"b100 after leave"`}
	if g := got.list(); !slices.Equal(g, want) {
		t.Errorf("handler saw %v, want %v", g, want)
	}
}

// The sequence number is the wall clock in nanoseconds where it can be, so a
// restarted node starts above what it sent before unless its clock was set
// back across the restart, and one more than the last where it cannot: two
// snapshots in the same clock tick, or a clock stepped back while it runs.
func TestAudit_SnapshotSeqIsStrictlyIncreasing(t *testing.T) {
	var s seqSource
	const frozen = int64(1_800_000_000_000_000_000)
	prev := int64(0)
	for i := range 10_000 {
		got := s.next(frozen) // the clock does not move
		if got <= prev {
			t.Fatalf("call %d returned %d after %d", i, got, prev)
		}
		prev = got
	}
	if got := s.next(frozen - int64(time.Hour)); got != prev+1 {
		t.Fatalf("after the clock stepped back: %d, want %d", got, prev+1)
	}
	later := frozen + int64(time.Hour)
	if got := s.next(later); got != later {
		t.Fatalf("with the clock ahead of the last number: %d, want the clock (%d)", got, later)
	}

	// A restart: a fresh source at a later wall clock is above the old one.
	var restarted seqSource
	if got := restarted.next(later + int64(time.Minute)); got <= later {
		t.Fatalf("restarted source returned %d, not above %d", got, later)
	}

	// Concurrent senders never share a number.
	var mu sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				n := s.next(frozen)
				mu.Lock()
				if seen[n] {
					t.Errorf("seq %d handed out twice", n)
				}
				seen[n] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

// Ordering state is kept per sender and dropped when the sender leaves, so it
// stays bounded by the cluster's size.
func TestAudit_NodeLeavingDropsItsOrderingState(t *testing.T) {
	c := offlineCluster(nil)
	c.Scoped("mx").RegisterRateLimitHandler(func([]byte) {})
	c.Scoped("mx").RegisterConnectionStateHandler(func([]byte) {})
	for _, node := range []string{"node-b", "node-c"} {
		c.NotifyMsg(snapshot(t, MessageTypeRateLimit, node, 1, `[]`))
		c.NotifyMsg(snapshot(t, MessageTypeConnectionState, node, 1, `{}`))
	}
	// Gossip for a scope nobody here handles leaves no ordering state behind.
	c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "smtp", Node: "node-d", Seq: 1}.bytes(t))

	c.NotifyLeave(&memberlist.Node{Name: "node-b"})

	c.orderMu.Lock()
	defer c.orderMu.Unlock()
	var kept []string
	for key := range c.order {
		kept = append(kept, key.node+"/"+key.kind.String())
	}
	slices.Sort(kept)
	if want := []string{"node-c/connection_state", "node-c/rate_limit"}; !slices.Equal(kept, want) {
		t.Errorf("ordering state kept for %v, want %v", kept, want)
	}
}

// The stream's lock is held while its handler runs. memberlist calls NotifyMsg
// from its UDP handler and from TCP connections at once; were the lock let go
// before the handler, a newer snapshot could be handled while an older one
// still is, and the older one, finishing last, would stand. The map lock is
// not held, so NotifyLeave, which memberlist calls under its node lock, does
// not wait on a handler.
func TestAudit_NewerSnapshotWaitsWhileAnOlderOneIsHandled(t *testing.T) {
	c := offlineCluster(nil)
	entered := make(chan string, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	finished := &payloads{}
	c.Scoped("mx").RegisterRateLimitHandler(func(data []byte) {
		entered <- string(data)
		if string(data) == `"b100"` {
			<-release
		}
		finished.add(data)
	})
	older := snapshot(t, MessageTypeRateLimit, "node-b", 100, `"b100"`)
	newer := snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200"`)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); c.NotifyMsg(older) }()
	select {
	case got := <-entered:
		if got != `"b100"` {
			t.Fatalf("first handled %s, want b100", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("b100 never reached its handler")
	}
	// b100 is being handled, and stays so until unblock.

	left := make(chan struct{})
	go func() { defer close(left); c.NotifyLeave(&memberlist.Node{Name: "node-c"}) }()
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("NotifyLeave waited on a handler that was running")
	}

	wg.Add(1)
	go func() { defer wg.Done(); c.NotifyMsg(newer) }()
	select {
	case got := <-entered:
		t.Errorf("%s reached its handler while b100 was still being handled", got)
	case <-time.After(200 * time.Millisecond):
	}

	unblock()
	wg.Wait()
	if g, want := finished.list(), []string{`"b100"`, `"b200"`}; !slices.Equal(g, want) {
		t.Errorf("handlers finished in the order %v, want %v", g, want)
	}
}

// An ordering drop is counted as reason "stale" when the snapshot is older than
// the last one handled: overtaken on the way, or from a sender whose clock,
// after a restart its peers did not notice, reads earlier than the last
// snapshot it sent before (stepped back and not caught up). A repeat of the
// last one is memberlist retransmitting it, which it does routinely, and is
// not counted.
func TestAudit_StaleSnapshotsAreCounted(t *testing.T) {
	m := newTestMetrics("cluster_stale")
	c := offlineCluster(nil)
	c.SetMetrics(m)
	got := &payloads{}
	c.Scoped("mx").RegisterRateLimitHandler(got.add)

	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200"`))
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 200, `"b200"`)) // retransmitted
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 100, `"b100"`)) // older
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 150, `"b150"`)) // older
	c.NotifyMsg(snapshot(t, MessageTypeRateLimit, "node-b", 0, `"event"`))  // no seq: never dropped

	if g, want := got.list(), []string{`"b200"`, `"event"`}; !slices.Equal(g, want) {
		t.Errorf("handler saw %v, want %v", g, want)
	}
	if n := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("rate_limit", "stale")); n != 2 {
		t.Errorf("rate_limit drops counted as stale: %v, want 2", n)
	}
}

// soloCluster starts a one-node cluster on a port nothing else uses.
func soloCluster(t *testing.T, name string) *Cluster {
	t.Helper()
	return startNode(t, Config{NodeName: name})
}

// startNode starts a node with cfg on 127.0.0.1, at a port nothing else uses,
// logging nowhere unless cfg has a logger, and shuts it down after the test.
func startNode(t *testing.T, cfg Config) *Cluster {
	t.Helper()
	cfg.BindAddr, cfg.BindPort = "127.0.0.1", freePort(t)
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c, err := NewCluster(cfg)
	if err != nil {
		t.Fatalf("cluster: %v", err)
	}
	t.Cleanup(func() { c.Shutdown() })
	return c
}

// memberAddr is the address another node joins c at.
func memberAddr(c *Cluster) string {
	n := c.LocalNode()
	return net.JoinHostPort(n.Addr.String(), strconv.Itoa(int(n.Port)))
}

// freePort finds a port free for both TCP and UDP on 127.0.0.1, as memberlist
// binds both.
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		l.Close()
		if err == nil {
			u.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// drain takes what the node has queued for UDP gossip, as memberlist would,
// and empties the queue.
func drain(t *testing.T, c *Cluster, want int) [][]byte {
	t.Helper()
	msgs := c.GetBroadcasts(0, 1<<20)
	resetQueue(c)
	if len(msgs) != want {
		t.Fatalf("%d messages queued, want %d", len(msgs), want)
	}
	return msgs
}

// resetQueue empties the node's gossip queue but for its anchor, as NewCluster
// leaves it, holding queueMu as every call into the queue does (see enqueue).
func resetQueue(c *Cluster) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	c.broadcasts.Reset()
	c.broadcasts.QueueBroadcast(queueAnchor{})
}

// queuedBroadcasts is the number of messages on the node's gossip queue as
// memberlist counts them, the anchor not counted.
func (c *Cluster) queuedBroadcasts() int {
	return c.broadcasts.NumQueued() - 1
}

func decodeWire(t *testing.T, b []byte) wireMessage {
	t.Helper()
	var m wireMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
