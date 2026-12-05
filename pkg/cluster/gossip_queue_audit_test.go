package cluster

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/memberlist"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Review of PR #29, audit item D7 (docs/security-audit-todo.md): every auth
// rate-limit event went onto memberlist's broadcast queue as a plain
// broadcast. Events never replaced one another and nothing capped or pruned
// the queue; an event left it only after its third transmission, so a
// two-node cluster drained about eight a second, and once every peer had
// stopped answering for a while (see maxQueuedBroadcasts) nothing drained at
// all. Each QueueBroadcast walked the whole queue under the mutex that gossip
// and every ping's piggyback wait on. An event too large for one packet got a
// goroutine of its own sending it over TCP to every member, with no bound on
// how many.

// What a node warns, at most every dropWarnInterval, while it drops messages.
const (
	queueFullLine = "cluster gossip queue full - dropping messages"
	sendBusyLine  = "cluster gossip: too many large messages being sent - dropping"
)

func TestAudit_EventsAboutOneSubjectTakeOneQueueEntry(t *testing.T) {
	c := soloCluster(t, "node-a")
	m := newTestMetrics("cluster_one_subject")
	c.SetMetrics(m)
	sub := c.Scoped("submission")
	for i := range 200 {
		for subject, prio := range map[string]Priority{"FAILURE_COUNT 203.0.113.7": PriorityNormal, "USERNAME_FAILURE user@example.com": PriorityLow} {
			if err := sub.BroadcastAuthRateLimit(subject, prio, []byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := c.queuedBroadcasts(); n != 2 {
		t.Fatalf("%d events queued for two subjects, want 2", n)
	}
	// A replaced event is not a dropped one.
	if got := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "queue_full")); got != 0 {
		t.Errorf("drops counted as queue_full: %v, want 0: replacing a queued event drops nothing", got)
	}
	// The newest event about each subject is the one that waits.
	for _, msg := range drain(t, c, 2) {
		if p := string(decodeWire(t, msg).Payload); p != `{"n":199}` {
			t.Errorf("queued event %s, want the newest", p)
		}
	}

	// A subject belongs to its server: another server's event about the same
	// address goes to another handler and replaces nothing.
	for _, scope := range []string{"submission", "smtps"} {
		if err := c.Scoped(scope).BroadcastAuthRateLimit("FAILURE_COUNT 203.0.113.7", PriorityNormal, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	// An event without a subject is never replaced.
	for range 2 {
		if err := sub.BroadcastAuthRateLimit("", PriorityNormal, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if n := c.queuedBroadcasts(); n != 4 {
		t.Errorf("%d queued, want 4: one per server for the subject, and both events without one", n)
	}
}

// memberlist's queue (v0.5.3, the same in v0.7.0) numbers its messages from 1
// again whenever it is empty, and a message that then gets the transmit
// count, length and number of one still queued overwrites it in the queue's
// tree: lost, while its name still points at it. The queue empties for a
// moment when the only queued message is replaced - an address failing again
// while nothing else waits - and when gossip takes every queued message; the
// next message of the same length, here a FAILURE_COUNT for a neighbouring
// address, then overwrote one.
func TestAudit_QueuedEventsAreNotLostToReusedNumbers(t *testing.T) {
	c := soloCluster(t, "node-a")
	sub := c.Scoped("submission")
	event := func(ip string, n int) {
		t.Helper()
		if err := sub.BroadcastAuthRateLimit("FAILURE_COUNT "+ip, PriorityNormal, []byte(fmt.Sprintf(`{"ip":%q,"n":%d}`, ip, n))); err != nil {
			t.Fatal(err)
		}
	}
	// What gossip sends until it has sent everything queued as often as it
	// sends a message, which leaves the queue as gossip leaves it.
	queued := func() map[string]bool {
		t.Helper()
		got := map[string]bool{}
		for round := 0; ; round++ {
			msgs := c.GetBroadcasts(0, 1<<20)
			if len(msgs) == 0 {
				return got
			}
			if round == 10 {
				t.Fatalf("still sending after %d rounds of gossip", round)
			}
			for _, msg := range msgs {
				got[string(decodeWire(t, msg).Payload)] = true
			}
		}
	}
	expect := func(got map[string]bool, want ...string) {
		t.Helper()
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s was lost on the queue (queued: %v)", w, got)
			}
		}
	}

	// The only queued message, replaced twice.
	for n := range 3 {
		event("203.0.113.7", n)
	}
	event("203.0.113.8", 0)
	expect(queued(), `{"ip":"203.0.113.7","n":2}`, `{"ip":"203.0.113.8","n":0}`)

	// Gossip takes every queued message, then a packet with room for one.
	event("203.0.113.9", 0)
	one := c.GetBroadcasts(0, 1<<20)
	if len(one) != 1 {
		t.Fatalf("%d messages queued, want 1", len(one))
	}
	event("203.0.113.6", 0)
	c.GetBroadcasts(0, len(one[0]))
	expect(queued(), `{"ip":"203.0.113.9","n":0}`, `{"ip":"203.0.113.6","n":0}`)
}

// The queue holds at most maxQueuedBroadcasts messages. Past that a new
// message is refused - counted as queue_full under its type, and warned about
// at most every dropWarnInterval, each warning saying how many were refused
// since the last - and what is queued stays until gossip has sent it. A newer
// message about a queued subject still replaces it, and that is no drop; nor
// is a message leaving the queue because it has been sent.
func TestAudit_GossipQueueIsCappedAndRefusalsAreCounted(t *testing.T) {
	rec := &logRecorder{}
	c := startNode(t, Config{NodeName: "node-a", Logger: slog.New(rec)})
	var clock atomic.Int64 // the time the node's warnings go by
	clock.Store(time.Now().UnixNano())
	c.now = func() time.Time { return time.Unix(0, clock.Load()) }
	m := newTestMetrics("cluster_queue_full")
	c.SetMetrics(m)
	sub := c.Scoped("submission")
	dropped := func() float64 {
		return testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "queue_full"))
	}
	event := func(i int, payload string) {
		t.Helper()
		if err := sub.BroadcastAuthRateLimit(fmt.Sprintf("BLOCK_IP 2001:db8::%x", i), PriorityHigh, []byte(payload)); err != nil {
			t.Fatal(err)
		}
	}

	const extra = 100
	payload := func(i int) string { return fmt.Sprintf(`{"n":"%04d"}`, i) } // all of one length
	for i := range maxQueuedBroadcasts + extra {
		event(i, payload(i))
	}
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts {
		t.Errorf("%d messages queued, want the cap (%d)", n, maxQueuedBroadcasts)
	}
	if got := dropped(); got != extra {
		t.Errorf("drops counted as queue_full: %v, want %d", got, extra)
	}
	warnings := rec.lines(slog.LevelWarn, queueFullLine)
	if len(warnings) != 1 {
		t.Fatalf("%d warnings for %d drops, want 1", len(warnings), extra)
	}
	expectAttrs(t, warnings[0], map[string]string{"dropped": "1", "queued": fmt.Sprint(maxQueuedBroadcasts),
		"limit": fmt.Sprint(maxQueuedBroadcasts)})
	expectHint(t, warnings[0], "cluster_sync_enabled")

	// The next warning comes once dropWarnInterval has passed, and counts
	// every refusal since the first.
	clock.Add(int64(dropWarnInterval))
	event(maxQueuedBroadcasts+extra, payload(maxQueuedBroadcasts+extra))
	const refused = extra + 1
	if warnings = rec.lines(slog.LevelWarn, queueFullLine); len(warnings) != 2 {
		t.Fatalf("%d warnings once dropWarnInterval had passed, want 2", len(warnings))
	}
	expectAttrs(t, warnings[1], map[string]string{"dropped": fmt.Sprint(refused - 1)})

	// At the cap, a newer event about a queued subject still replaces it.
	const replaced = maxQueuedBroadcasts / 2
	event(replaced, `{"n":"newer"}`)
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts {
		t.Errorf("%d messages queued after a replacement at the cap, want %d", n, maxQueuedBroadcasts)
	}
	if got := dropped(); got != refused {
		t.Errorf("drops counted as queue_full: %v after a replacement at the cap, want still %d", got, refused)
	}

	// What gossip sends is what was queued first, each message as often as
	// gossip sends one, after which it leaves the queue.
	sent := map[string]bool{}
	for round := 0; c.queuedBroadcasts() > 0; round++ {
		if round == 100 {
			t.Fatalf("%d messages still queued after %d rounds of gossip", c.queuedBroadcasts(), round)
		}
		for _, msg := range c.GetBroadcasts(0, 1<<20) {
			sent[string(decodeWire(t, msg).Payload)] = true
		}
	}
	if len(sent) != maxQueuedBroadcasts {
		t.Errorf("%d different events sent, want %d", len(sent), maxQueuedBroadcasts)
	}
	if !sent[`{"n":"newer"}`] || sent[payload(replaced)] {
		t.Error("the event that replaced a queued one at the cap was not the one sent")
	}
	if !sent[payload(0)] || sent[payload(maxQueuedBroadcasts)] {
		t.Error("the queue kept events refused at the cap instead of those queued before")
	}
	if got := dropped(); got != refused {
		t.Errorf("drops counted as queue_full: %v once everything was sent, want still %d", got, refused)
	}

	// And there is room again.
	for i := range maxQueuedBroadcasts {
		event(maxQueuedBroadcasts+refused+i, `{}`)
	}
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts {
		t.Errorf("%d of %d new events queued after the queue drained, want all", n, maxQueuedBroadcasts)
	}
	if got := dropped(); got != refused {
		t.Errorf("drops counted as queue_full: %v, want still %d", got, refused)
	}
}

// A filling queue refuses what matters least first: a new event is refused
// once the queue holds its priority's share - half of maxQueuedBroadcasts for
// PriorityLow, three quarters for PriorityNormal, all of it for PriorityHigh -
// so a flood of statistics cannot crowd out what peers enforce. memberlist's
// Prune would not do: with nothing sent yet it sheds the SHORTEST messages, so
// a flood of longer username events would take a new block or an operator's
// unblock off the queue the moment it was queued.
func TestAudit_GossipQueueRefusesLowerPrioritiesFirst(t *testing.T) {
	c := soloCluster(t, "node-a")
	m := newTestMetrics("cluster_queue_priority")
	c.SetMetrics(m)
	sub := c.Scoped("submission")
	dropped := func() float64 {
		return testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "queue_full"))
	}
	flood := func(prio Priority, kind string, n int, pad string) {
		t.Helper()
		for i := range n {
			payload := fmt.Sprintf(`{"kind":%q,"n":%d,"pad":%q}`, kind, i, pad)
			if err := sub.BroadcastAuthRateLimit(fmt.Sprintf("%s %d", kind, i), prio, []byte(payload)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Longer than any block or unblock: the messages Prune would keep.
	flood(PriorityLow, "USERNAME_FAILURE", 2*maxQueuedBroadcasts, strings.Repeat("u", 300))
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts/2 {
		t.Errorf("%d queued after a flood of low-priority events, want half the cap (%d)", n, maxQueuedBroadcasts/2)
	}
	flood(PriorityNormal, "FAILURE_COUNT", 2*maxQueuedBroadcasts, "")
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts*3/4 {
		t.Errorf("%d queued after a flood of normal events, want three quarters of the cap (%d)", n, maxQueuedBroadcasts*3/4)
	}
	if got, want := dropped(), float64(2*maxQueuedBroadcasts-maxQueuedBroadcasts/2+2*maxQueuedBroadcasts-maxQueuedBroadcasts/4); got != want {
		t.Errorf("drops counted as queue_full: %v, want %v", got, want)
	}

	// Blocks, unblocks and snapshots still get in.
	flood(PriorityHigh, "BLOCK_IP", 1, "")
	flood(PriorityHigh, "UNBLOCK_IP", 1, "")
	if err := c.Scoped("smtps").BroadcastRateLimit([]byte(`["snapshot"]`)); err != nil {
		t.Fatal(err)
	}
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts*3/4+3 {
		t.Errorf("%d queued, want %d: the block, the unblock and the snapshot", n, maxQueuedBroadcasts*3/4+3)
	}
	sent := map[string]bool{}
	for round := 0; c.queuedBroadcasts() > 0 && round < 100; round++ {
		for _, msg := range c.GetBroadcasts(0, 1<<20) {
			sent[string(decodeWire(t, msg).Payload)] = true
		}
	}
	for _, want := range []string{`{"kind":"BLOCK_IP","n":0,"pad":""}`, `{"kind":"UNBLOCK_IP","n":0,"pad":""}`, `["snapshot"]`} {
		if !sent[want] {
			t.Errorf("%s was never sent", want)
		}
	}
}

// A Priority left unset, and one this build does not know, counts as low: the
// first a filling queue refuses. The zero value was PriorityHigh, so a caller
// that forgot to set one was refused only when the queue was full.
func TestAudit_UnsetOrUnknownPriorityIsLow(t *testing.T) {
	c := soloCluster(t, "node-a")
	sub := c.Scoped("submission")
	var unset Priority
	for _, prio := range []Priority{unset, -1, 3, 100} {
		resetQueue(c)
		for i := range maxQueuedBroadcasts {
			if err := sub.BroadcastAuthRateLimit(fmt.Sprintf("USERNAME_FAILURE u%d", i), prio, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
		if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts/2 {
			t.Errorf("Priority(%d): %d queued, want half the queue (%d), as for PriorityLow", int(prio), n, maxQueuedBroadcasts/2)
		}
	}
}

// A snapshot is always queued. Its name, its type and scope, gives it one
// place on the queue at most, so refusing it would bound nothing, and peers
// would go without this node's connection counts and rate-limit windows for as
// long as the queue stayed full. Blocks and unblocks are not let past the cap,
// so the queue holds at most maxQueuedBroadcasts messages and one per snapshot
// type and scope.
func TestAudit_SnapshotsAreQueuedWhenTheQueueIsFull(t *testing.T) {
	c := soloCluster(t, "node-a")
	m := newTestMetrics("cluster_queue_snapshots")
	c.SetMetrics(m)
	refused := func(kind string) float64 {
		return testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues(kind, "queue_full"))
	}
	event := func(subject string) {
		t.Helper()
		if err := c.Scoped("submission").BroadcastAuthRateLimit(subject, PriorityHigh, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	blocks := func(n int) {
		t.Helper()
		for i := range n {
			event(fmt.Sprintf("BLOCK_IP 2001:db8::%x", i))
		}
	}
	scopes := []string{"", "smtps", "submission"}
	names := 2 * len(scopes) // a rate-limit and a connection-state snapshot per scope
	snapshots := func(round int) {
		t.Helper()
		for _, scope := range scopes {
			s := c.Scoped(scope)
			if err := s.BroadcastRateLimit([]byte(fmt.Sprintf(`[%d]`, round))); err != nil {
				t.Fatal(err)
			}
			if err := s.BroadcastConnectionState([]byte(fmt.Sprintf(`{"round":%d}`, round))); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The queue full of blocks: one more is refused, a snapshot is not, and a
	// newer snapshot replaces it.
	blocks(maxQueuedBroadcasts + 1)
	if n, got := c.queuedBroadcasts(), refused("auth_rate_limit"); n != maxQueuedBroadcasts || got != 1 {
		t.Fatalf("%d queued and %v refused after %d blocks, want %d and 1", n, got, maxQueuedBroadcasts+1, maxQueuedBroadcasts)
	}
	for round := range 3 {
		snapshots(round)
		if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts+names {
			t.Errorf("round %d: %d queued, want %d: the blocks, and one snapshot per type and scope", round, n, maxQueuedBroadcasts+names)
		}
	}
	for _, kind := range []string{"rate_limit", "connection_state"} {
		if got := refused(kind); got != 0 {
			t.Errorf("%s snapshots refused: %v, want none", kind, got)
		}
	}
	// Past the cap by the snapshots, the queue still refuses blocks and unblocks.
	event("BLOCK_IP 192.0.2.1")
	event("UNBLOCK_IP 192.0.2.2")
	if n, got := c.queuedBroadcasts(), refused("auth_rate_limit"); n != maxQueuedBroadcasts+names || got != 3 {
		t.Errorf("%d queued and %v refused, want %d and 3", n, got, maxQueuedBroadcasts+names)
	}

	// Of the snapshots, gossip sends the newest of each type and scope.
	sent := map[string]string{}
	for round := 0; c.queuedBroadcasts() > 0; round++ {
		if round == 100 {
			t.Fatalf("%d messages still queued after %d rounds of gossip", c.queuedBroadcasts(), round)
		}
		for _, msg := range c.GetBroadcasts(0, 1<<20) {
			if w := decodeWire(t, msg); w.Type != MessageTypeAuthRateLimit {
				sent[fmt.Sprintf("%s %q", w.Type, w.Scope)] = string(w.Payload)
			}
		}
	}
	if len(sent) != names {
		t.Errorf("%d snapshots sent, want %d: %v", len(sent), names, sent)
	}
	for name, payload := range sent {
		if payload != `[2]` && payload != `{"round":2}` {
			t.Errorf("%s: sent %s, want the newest (round 2)", name, payload)
		}
	}

	// Queued first, snapshots take their places like any message: blocks then
	// fill the queue to the cap and no further.
	resetQueue(c)
	snapshots(3)
	blocks(maxQueuedBroadcasts)
	if n := c.queuedBroadcasts(); n != maxQueuedBroadcasts {
		t.Errorf("%d queued, want %d: blocks are refused at the cap, the snapshots counted", n, maxQueuedBroadcasts)
	}
}

// memberlist calls Finished from inside GetBroadcasts for each message gossip
// has sent as often as it sends one, and Finished takes the message off
// c.queued, the map enqueue counts the queue by. queueMu is held around every
// call into the queue, so gossip and the senders never touch that map at once
// and the count stays memberlist's. Here gossip runs while events about
// distinct and repeated subjects are queued, as memberlist's gossip and ping
// handlers do. The test is meant for the race detector, which reports the
// map's unguarded use if GetBroadcasts does not take the lock, on one CPU
// too. Without it the test fails only by chance, mostly through the runtime's
// own check for concurrent map access, which needs two goroutines running at
// once: often on several CPUs, rarely if ever on one.
func TestAudit_GossipAndSendersTakeTurnsOnTheQueue(t *testing.T) {
	c := soloCluster(t, "node-a")
	sub := c.Scoped("submission")

	stop := make(chan struct{})
	var gossip sync.WaitGroup
	for range 2 {
		gossip.Add(1)
		go func() {
			defer gossip.Done()
			for {
				select {
				case <-stop:
					return
				default:
					c.GetBroadcasts(0, 1400)
					runtime.Gosched()
				}
			}
		}()
	}
	var senders sync.WaitGroup
	for g := range 4 {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for i := range 1000 {
				subject, prio := fmt.Sprintf("FAILURE_COUNT 192.0.2.%d", i%64), PriorityNormal // replaces
				if i%2 == 1 {
					subject, prio = fmt.Sprintf("USERNAME_FAILURE u%d.%d", g, i), PriorityLow // new
				}
				if err := sub.BroadcastAuthRateLimit(subject, prio, []byte(`{}`)); err != nil {
					t.Error(err)
					return
				}
				runtime.Gosched() // let gossip in between, even on one CPU
			}
		}()
	}
	senders.Wait()
	close(stop)
	gossip.Wait()

	// What enqueue counts is what memberlist holds, until gossip has sent it
	// all.
	for round := 0; ; round++ {
		c.queueMu.Lock()
		counted := len(c.queued)
		c.queueMu.Unlock()
		if n := c.queuedBroadcasts(); counted != n {
			t.Fatalf("enqueue counts %d queued messages, memberlist holds %d", counted, n)
		}
		if counted == 0 {
			break
		}
		if round == 100 {
			t.Fatalf("%d messages still queued after %d rounds of gossip", counted, round)
		}
		c.GetBroadcasts(0, 1<<20)
	}
}

// Every message the cluster queues is a memberlist NamedBroadcast, which
// QueueBroadcast looks up in a map. A plain Broadcast makes memberlist walk the
// whole queue and ask each plain message in it whether the new one replaces it,
// under the mutex gossip waits on, so every insert cost more the longer the
// queue grew. Snapshots replace one another by name as well.
func TestAudit_QueuedMessagesAreNamed(t *testing.T) {
	c := soloCluster(t, "node-a")
	for round := range 3 {
		for i := range 50 {
			s := c.Scoped(fmt.Sprintf("server%d", i))
			if err := s.BroadcastRateLimit([]byte(fmt.Sprintf(`[%d]`, round))); err != nil {
				t.Fatal(err)
			}
			if err := s.BroadcastConnectionState([]byte(fmt.Sprintf(`{"round":%d}`, round))); err != nil {
				t.Fatal(err)
			}
			if err := s.BroadcastAuthRateLimit(fmt.Sprintf("BLOCK_IP 192.0.2.%d", i), PriorityHigh, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := c.queuedBroadcasts(); n != 150 {
		t.Errorf("%d queued, want 150: one per type and server, and one per event subject", n)
	}

	// A plain broadcast still takes memberlist's walk. It must find nothing of
	// ours there to compare itself with.
	spy := &plainBroadcast{}
	c.queueMu.Lock()
	c.broadcasts.QueueBroadcast(spy)
	c.queueMu.Unlock()
	if spy.compared != 0 {
		t.Errorf("memberlist compared a new message with %d of ours: they are not named", spy.compared)
	}
}

// plainBroadcast is a broadcast that is neither named nor unique, and counts
// the queued messages memberlist compares it with.
type plainBroadcast struct{ compared int }

func (p *plainBroadcast) Invalidates(memberlist.Broadcast) bool { p.compared++; return false }
func (p *plainBroadcast) Message() []byte                       { return []byte(`{}`) }
func (p *plainBroadcast) Finished()                             {}

// memberlist answers pings from inside Create on, before NewCluster has set
// ml, and every answer asks the cluster for gossip to piggyback. With a message
// queued, memberlist's GetBroadcasts asks NumNodes, which reads ml unlocked:
// the queue's anchor, once queued before Create, made that a data race with
// NewCluster setting ml whenever a peer pinged a node that had just started.
// Pings with no node name are answered by whoever listens. This test fails
// only under the race detector.
func TestAudit_PingsWhileANodeStartsDoNotRace(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	for range 5 {
		port := freePort(t)
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			ping := []byte{0, 0x80} // memberlist's pingMsg, then an empty msgpack map
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = conn.WriteTo(ping, to)
				}
			}
		}()
		c, err := NewCluster(Config{NodeName: "node-b", BindAddr: "127.0.0.1", BindPort: port, Logger: discard})
		if err == nil {
			time.Sleep(20 * time.Millisecond) // and pings answered once it runs
			c.Shutdown()
		}
		close(stop)
		<-done
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}

// An event too large for a packet goes to every member over TCP, on a
// goroutine of its own. At most maxReliableEventSends are in flight; past that
// one is dropped and counted. Before, a burst towards a slow or unreachable
// peer - memberlist's TCP timeout is 10 s a member - piled up one goroutine
// per event.
func TestAudit_LargeEventSendsAreBounded(t *testing.T) {
	rec := &logRecorder{}
	a := startNode(t, Config{NodeName: "node-a", Logger: slog.New(rec)})
	b := startNode(t, Config{NodeName: "node-b", Peers: []string{memberAddr(a)}})
	if !waitFor(5*time.Second, func() bool { return a.NumMembers() == 2 && b.NumMembers() == 2 }) {
		t.Fatal("cluster did not converge")
	}
	m := newTestMetrics("cluster_send_busy")
	a.SetMetrics(m)

	// A peer that takes its time: every send waits until release.
	var calls, inFlight atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	a.sendReliable = func(*memberlist.Node, []byte) error {
		calls.Add(1)
		inFlight.Add(1)
		defer inFlight.Add(-1)
		<-release
		return nil
	}

	before := runtime.NumGoroutine()
	const sent = 3 * maxReliableEventSends
	for i := range sent {
		if err := a.BroadcastAuthRateLimit(fmt.Sprintf("USERNAME_FAILURE u%d", i), PriorityLow, bigJSONPayload(t, 2000)); err != nil {
			t.Fatal(err)
		}
	}
	if !waitFor(5*time.Second, func() bool { return inFlight.Load() >= maxReliableEventSends }) {
		t.Fatalf("%d large events being sent, want %d", inFlight.Load(), maxReliableEventSends)
	}
	time.Sleep(200 * time.Millisecond) // time for any further send to start
	if n := inFlight.Load(); n != maxReliableEventSends {
		t.Errorf("%d large events being sent at once, want at most %d", n, maxReliableEventSends)
	}
	if grew := runtime.NumGoroutine() - before; grew > maxReliableEventSends+16 {
		t.Errorf("%d more goroutines while %d large events were sent, want about %d", grew, sent, maxReliableEventSends)
	}
	if got := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "send_busy")); got != sent-maxReliableEventSends {
		t.Errorf("drops counted as send_busy: %v, want %d", got, sent-maxReliableEventSends)
	}
	if n := len(rec.lines(slog.LevelWarn, sendBusyLine)); n != 1 {
		t.Errorf("%d warnings for %d drops, want 1", n, sent-maxReliableEventSends)
	}

	// The slots come back when the sends end.
	unblock()
	if !waitFor(5*time.Second, func() bool { return inFlight.Load() == 0 }) {
		t.Fatal("large sends did not finish")
	}
	if err := a.BroadcastAuthRateLimit("USERNAME_FAILURE again", PriorityLow, bigJSONPayload(t, 2000)); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { return calls.Load() == maxReliableEventSends+1 }) {
		t.Errorf("%d sends after the slots came back, want %d", calls.Load(), maxReliableEventSends+1)
	}
}
