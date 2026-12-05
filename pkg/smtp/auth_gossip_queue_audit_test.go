package smtp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/cluster"
	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/metrics"
)

// Review of PR #29, audit item D7 (docs/security-audit-todo.md): each failed
// AUTH queues about two events on memberlist's broadcast queue, which nothing
// bounded. The cluster now keeps one queued event per subject: a newer event
// with the same subject replaces the one still waiting. These tests pin what a
// subject is, so that a replacement never loses what a peer needs, and which
// events a filling queue refuses first, so that blocks and unblocks get
// through.

func TestAudit_AuthEventSubjectIsItsTypeAndWhatItIsAbout(t *testing.T) {
	const ip, subnet, user = "203.0.113.7", "203.0.113.0/24", "user@example.com"
	events := []AuthRateLimitEvent{
		{Type: AuthRateLimitEventBlockIP, IP: ip},
		{Type: AuthRateLimitEventUnblockIP, IP: ip},
		{Type: AuthRateLimitEventFailureCount, IP: ip},
		{Type: AuthRateLimitEventBlockSubnet, Subnet: subnet},
		{Type: AuthRateLimitEventUnblockSubnet, Subnet: subnet},
		{Type: AuthRateLimitEventUsernameFailure, Username: user},
		{Type: AuthRateLimitEventUsernameSuccess, Username: user},
	}
	seen := map[string]AuthRateLimitEventType{}
	for _, e := range events {
		subject := eventSubject(e)
		if subject == "" {
			t.Errorf("%s has no subject", e.Type)
		}
		// Events of different types about one address are never merged: a
		// FAILURE_COUNT carries no block, a BLOCK_IP no delay, an UNBLOCK_IP
		// lifts what a BLOCK_IP set.
		if other, dup := seen[subject]; dup {
			t.Errorf("%s and %s share the subject %q: one would replace the other", e.Type, other, subject)
		}
		seen[subject] = e.Type

		// A later event of the same type about the same thing replaces it,
		// whatever it says.
		later := e
		later.Timestamp, later.NodeID, later.FailureCount = time.Now(), "node-a", 42
		later.BlockedUntil, later.LastDelay = time.Now().Add(time.Hour), time.Minute
		if s := eventSubject(later); s != subject {
			t.Errorf("%s: subject %q changed to %q with the event's values", e.Type, subject, s)
		}
	}

	for _, pair := range [][2]AuthRateLimitEvent{
		{{Type: AuthRateLimitEventBlockIP, IP: ip}, {Type: AuthRateLimitEventBlockIP, IP: "203.0.113.8"}},
		{{Type: AuthRateLimitEventBlockSubnet, Subnet: subnet}, {Type: AuthRateLimitEventBlockSubnet, Subnet: "198.51.100.0/24"}},
		{{Type: AuthRateLimitEventUsernameFailure, Username: user}, {Type: AuthRateLimitEventUsernameFailure, Username: "other@example.com"}},
	} {
		if eventSubject(pair[0]) == eventSubject(pair[1]) {
			t.Errorf("events about different subjects share the subject %q", eventSubject(pair[0]))
		}
	}

	// A type this build does not know is never replaced.
	if s := eventSubject(AuthRateLimitEvent{Type: "SOMETHING_NEW", IP: ip}); s != "" {
		t.Errorf("an unknown event type has the subject %q, want none", s)
	}
}

// What a peer ends up with after the sender's queue merged a burst: the blocks
// stand, and the counts and delays are the newest. With one subject per
// address, a FAILURE_COUNT queued after a BLOCK_IP (a session that passed the
// check before the block, after a successful login forgave some of the
// address's failures) replaced the block, and the peer never blocked; a
// BLOCK_IP queued after a FAILURE_COUNT replaced the count, and the peer never
// delayed.
func TestAudit_PeerKeepsTheBlockWhenEventsAreMerged(t *testing.T) {
	a, b := gossipNode(t, "node-a"), gossipNode(t, "node-b")
	sender := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{}),
		cluster: a.Scoped("submission"), logger: discardLogger(), nodeID: "node-a", maxQueueSize: 10000}
	receiver := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{
		MaxAttemptsPerIP: 50, DelayStartThreshold: 3, SubnetMaxDistinctIPs: 8, SubnetMinFailures: 15,
		SubnetIPv4Prefix: 24, SubnetIPv6Prefix: 48,
	}), cluster: b.Scoped("submission"), logger: discardLogger(), nodeID: "node-b"}
	b.Scoped("submission").RegisterAuthRateLimitHandler(receiver.HandleClusterEvent)

	// ip is blocked between failure counts, ip2 after one; the subnet block is
	// elsewhere, so that it does not stand in for either.
	const ip, ip2, user = "203.0.113.7", "203.0.113.8", "user@example.com"
	now := time.Now()
	first, until := now.Add(-time.Minute), now.Add(30*time.Minute)
	for _, e := range []AuthRateLimitEvent{
		{Type: AuthRateLimitEventFailureCount, IP: ip, FailureCount: 3, LastDelay: time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventFailureCount, IP: ip, FailureCount: 4, LastDelay: 2 * time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventBlockIP, IP: ip, BlockedUntil: until, FailureCount: 50, FirstFailure: first},
		{Type: AuthRateLimitEventFailureCount, IP: ip, FailureCount: 5, LastDelay: 4 * time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventFailureCount, IP: ip2, FailureCount: 3, LastDelay: time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventBlockIP, IP: ip2, BlockedUntil: until, FailureCount: 50, FirstFailure: first},
		{Type: AuthRateLimitEventUsernameFailure, Username: user, FailureCount: 1, FirstFailure: first},
		{Type: AuthRateLimitEventUsernameFailure, Username: user, FailureCount: 2, FirstFailure: first},
		{Type: AuthRateLimitEventBlockSubnet, Subnet: "198.51.100.0/24", BlockedUntil: until, FailureCount: 20, FirstFailure: first},
	} {
		e.Timestamp, e.NodeID = now, "node-a"
		sender.broadcast(e)
	}

	msgs := a.GetBroadcasts(0, 1<<20) // everything queued, as gossip would take it
	if len(msgs) != 6 {
		t.Errorf("%d events queued, want 6: one per type and subject", len(msgs))
	}
	for _, msg := range msgs {
		b.NotifyMsg(msg)
	}

	peer := receiver.limiter
	for _, want := range []struct {
		ip    string
		delay time.Duration
	}{{ip, 4 * time.Second}, {ip2, time.Second}} {
		peer.ipMu.RLock()
		block := peer.blockedIPs[want.ip]
		peer.ipMu.RUnlock()
		if block == nil || !block.BlockedUntil.Equal(until) {
			t.Errorf("%s: the peer holds the block %+v, want one until %v", want.ip, block, until)
		}
		if err := peer.CanAttemptAuth(context.Background(), want.ip, ""); err == nil {
			t.Errorf("%s: the peer lets the address authenticate", want.ip)
		}
		if d := peer.GetAuthenticationDelay(want.ip); d != want.delay {
			t.Errorf("%s: the peer delays the address by %v, want the newest delay (%v)", want.ip, d, want.delay)
		}
	}
	peer.usernameMu.RLock()
	info := peer.usernameFailureCounts[user]
	peer.usernameMu.RUnlock()
	if info == nil || info.FailureCount != 2 {
		t.Errorf("the peer counts %+v failures for the user, want the newest count (2)", info)
	}
	if _, blocked := peer.subnetBlocked("198.51.100.99", time.Now()); !blocked {
		t.Error("the peer does not block the subnet")
	}
}

// What a peer keeps when two events of one type about one subject both reach
// it: the later block, and the higher count (ApplyBlockIP, ApplyBlockSubnet,
// ApplyFailureCount, ApplyUsernameFailure). That is why the sender's queue may
// merge them (eventSubject): the newer event alone leaves the peer where both
// would have, unless the sender's count went down in between, and then the
// peer gets the lower count it would otherwise never have taken.
func TestAudit_PeerKeepsTheLaterBlockAndTheHigherCount(t *testing.T) {
	receiver := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{
		MaxAttemptsPerIP: 50, DelayStartThreshold: 3, SubnetIPv4Prefix: 24, SubnetIPv6Prefix: 48,
	}), logger: discardLogger(), nodeID: "node-b"}
	const ip, blockedIP, subnet, user = "203.0.113.7", "203.0.113.8", "198.51.100.0/24", "user@example.com"
	now := time.Now()
	first, later, sooner := now.Add(-time.Minute), now.Add(30*time.Minute), now.Add(10*time.Minute)
	for _, e := range []AuthRateLimitEvent{
		{Type: AuthRateLimitEventBlockIP, IP: blockedIP, BlockedUntil: later, FailureCount: 50, FirstFailure: first},
		{Type: AuthRateLimitEventBlockIP, IP: blockedIP, BlockedUntil: sooner, FailureCount: 50, FirstFailure: first},
		{Type: AuthRateLimitEventBlockSubnet, Subnet: subnet, BlockedUntil: later, FailureCount: 20, FirstFailure: first},
		{Type: AuthRateLimitEventBlockSubnet, Subnet: subnet, BlockedUntil: sooner, FailureCount: 20, FirstFailure: first},
		{Type: AuthRateLimitEventFailureCount, IP: ip, FailureCount: 5, LastDelay: 4 * time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventFailureCount, IP: ip, FailureCount: 3, LastDelay: time.Second, FirstFailure: first},
		{Type: AuthRateLimitEventUsernameFailure, Username: user, FailureCount: 5, FirstFailure: first},
		{Type: AuthRateLimitEventUsernameFailure, Username: user, FailureCount: 3, FirstFailure: first},
	} {
		e.Timestamp, e.NodeID = now, "node-a"
		data, err := encodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		receiver.HandleClusterEvent(data)
	}

	peer := receiver.limiter
	peer.ipMu.RLock()
	block, count := peer.blockedIPs[blockedIP], peer.ipFailureCounts[ip]
	peer.ipMu.RUnlock()
	if block == nil || !block.BlockedUntil.Equal(later) {
		t.Errorf("%s: the peer holds the block %+v, want the later one (until %v)", blockedIP, block, later)
	}
	if count == nil || count.FailureCount != 5 {
		t.Errorf("%s: the peer counts %+v, want the higher count (5)", ip, count)
	}
	peer.subnetMu.RLock()
	sub := peer.subnets[subnet]
	peer.subnetMu.RUnlock()
	if sub == nil || !sub.BlockedUntil.Equal(later) {
		t.Errorf("%s: the peer holds %+v, want the later block (until %v)", subnet, sub, later)
	}
	peer.usernameMu.RLock()
	info := peer.usernameFailureCounts[user]
	peer.usernameMu.RUnlock()
	if info == nil || info.FailureCount != 5 {
		t.Errorf("the peer counts %+v failures for the user, want the higher count (5)", info)
	}
}

// A flood fills the sender's gossip queue: logins and failed logins of many
// users (USERNAME_SUCCESS and USERNAME_FAILURE, which only feed peers'
// statistics), then failed AUTHs from many addresses (FAILURE_COUNT). The
// queue refuses the username events past half its size and the failure counts
// past three quarters (eventPriority), so blocks and unblocks still get in.
// Bounded by memberlist's Prune instead, the queue would keep the LONGEST
// messages: username events about any ordinary address are longer than a
// block, so a new BLOCK_IP, an operator's UNBLOCK_IP or a BLOCK_SUBNET would
// be dropped the moment it was queued, and never reach a peer. Were a
// USERNAME_SUCCESS, which every successful login sends, as urgent as a block,
// a burst of logins alone would fill the queue and keep blocks and unblocks
// out.
func TestAudit_BlocksAndUnblocksGetThroughAFloodOfOtherEvents(t *testing.T) {
	a, b := gossipNode(t, "node-a"), gossipNode(t, "node-b")
	m := metrics.New("test_" + generateTraceID())
	a.SetMetrics(m)
	sender := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{}),
		cluster: a.Scoped("submission"), logger: discardLogger(), nodeID: "node-a", maxQueueSize: 10000}
	receiver := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{
		MaxAttemptsPerIP: 50, DelayStartThreshold: 3, SubnetMaxDistinctIPs: 8, SubnetMinFailures: 15,
		SubnetIPv4Prefix: 24, SubnetIPv6Prefix: 48,
	}), cluster: b.Scoped("submission"), logger: discardLogger(), nodeID: "node-b"}
	b.Scoped("submission").RegisterAuthRateLimitHandler(receiver.HandleClusterEvent)

	const blocked, unblocked, subnet, unblockedSubnet = "203.0.113.7", "203.0.113.8", "198.51.100.0/24", "192.0.2.0/24"
	now := time.Now()
	until := now.Add(30 * time.Minute)
	peer := receiver.limiter
	// The blocks an operator lifts on node-a.
	peer.ApplyBlockIP(unblocked, until, 50, now)
	peer.ApplyBlockSubnet(unblockedSubnet, until, 20, now)
	if err := peer.CanAttemptAuth(context.Background(), unblocked, ""); err == nil {
		t.Fatalf("the peer does not block %s to begin with", unblocked)
	}
	if _, isBlocked := peer.subnetBlocked("192.0.2.99", now); !isBlocked {
		t.Fatalf("the peer does not block %s to begin with", unblockedSubnet)
	}

	send := func(e AuthRateLimitEvent) {
		e.Timestamp, e.NodeID = now, "node-a"
		sender.broadcast(e)
	}
	const flood = 2048
	for i := range flood / 2 {
		user := fmt.Sprintf("someone.with.an.ordinary.address.%04d@example.com", i)
		send(AuthRateLimitEvent{Type: AuthRateLimitEventUsernameFailure, FailureCount: 1, FirstFailure: now, Username: user})
		send(AuthRateLimitEvent{Type: AuthRateLimitEventUsernameSuccess, Username: user})
	}
	for i := range flood {
		send(AuthRateLimitEvent{Type: AuthRateLimitEventFailureCount, FailureCount: 3, LastDelay: time.Second,
			FirstFailure: now, IP: fmt.Sprintf("2001:db8::%x", i)})
	}
	send(AuthRateLimitEvent{Type: AuthRateLimitEventBlockIP, IP: blocked, BlockedUntil: until, FailureCount: 50, FirstFailure: now})
	send(AuthRateLimitEvent{Type: AuthRateLimitEventUnblockIP, IP: unblocked})
	send(AuthRateLimitEvent{Type: AuthRateLimitEventBlockSubnet, Subnet: subnet, BlockedUntil: until, FailureCount: 20, FirstFailure: now})
	send(AuthRateLimitEvent{Type: AuthRateLimitEventUnblockSubnet, Subnet: unblockedSubnet})

	// The username events alternately, 256 of each until the queue is half
	// full, then 256 FAILURE_COUNTs until it is three quarters full; everything
	// else of the flood is refused, and counted.
	if got, want := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "queue_full")), float64(flood-512+flood-256); got != want {
		t.Errorf("events refused as queue_full: %v, want %v", got, want)
	}

	// Everything queued, as gossip takes it, until nothing is left.
	sent := map[AuthRateLimitEventType]map[string]bool{}
	for round := 0; ; round++ {
		msgs := a.GetBroadcasts(0, 1<<20)
		if len(msgs) == 0 {
			break
		}
		if round == 100 {
			t.Fatal("the gossip queue does not drain")
		}
		for _, msg := range msgs {
			var env cluster.GossipMessage
			var e AuthRateLimitEvent
			if err := json.Unmarshal(msg, &env); err != nil {
				t.Fatal(err)
			}
			if err := decodeEvent(env.Payload, &e); err != nil {
				t.Fatal(err)
			}
			if sent[e.Type] == nil {
				sent[e.Type] = map[string]bool{}
			}
			sent[e.Type][eventSubject(e)] = true
			b.NotifyMsg(msg)
		}
	}
	for typ, want := range map[AuthRateLimitEventType]int{
		AuthRateLimitEventUsernameFailure: 256, AuthRateLimitEventUsernameSuccess: 256,
		AuthRateLimitEventFailureCount: 256,
		AuthRateLimitEventBlockIP:      1, AuthRateLimitEventUnblockIP: 1,
		AuthRateLimitEventBlockSubnet: 1, AuthRateLimitEventUnblockSubnet: 1,
	} {
		if n := len(sent[typ]); n != want {
			t.Errorf("%d %s events sent, want %d", n, typ, want)
		}
	}

	if err := peer.CanAttemptAuth(context.Background(), blocked, ""); err == nil {
		t.Errorf("the peer lets %s authenticate: the BLOCK_IP never reached it", blocked)
	}
	if err := peer.CanAttemptAuth(context.Background(), unblocked, ""); err != nil {
		t.Errorf("the peer still refuses %s (%v): the UNBLOCK_IP never reached it", unblocked, err)
	}
	if _, isBlocked := peer.subnetBlocked("198.51.100.99", time.Now()); !isBlocked {
		t.Error("the peer does not block the subnet: the BLOCK_SUBNET never reached it")
	}
	if _, isBlocked := peer.subnetBlocked("192.0.2.99", time.Now()); isBlocked {
		t.Errorf("the peer still blocks %s: the UNBLOCK_SUBNET never reached it", unblockedSubnet)
	}
}

// How soon a filling gossip queue refuses each event (eventPriority), by what
// peers do with it: blocks and unblocks change what they enforce, refused only
// when the queue is full; a FAILURE_COUNT sets an address's delay there;
// USERNAME_FAILURE and USERNAME_SUCCESS only feed their statistics, and come
// with every AUTH, the second with every successful login.
func TestAudit_EventPriorityFollowsWhatPeersDoWithTheEvent(t *testing.T) {
	name := func(p cluster.Priority) string {
		switch p {
		case cluster.PriorityLow:
			return "low"
		case cluster.PriorityNormal:
			return "normal"
		case cluster.PriorityHigh:
			return "high"
		}
		return fmt.Sprintf("Priority(%d)", int(p))
	}
	for typ, want := range map[AuthRateLimitEventType]cluster.Priority{
		AuthRateLimitEventBlockIP:         cluster.PriorityHigh,
		AuthRateLimitEventUnblockIP:       cluster.PriorityHigh,
		AuthRateLimitEventBlockSubnet:     cluster.PriorityHigh,
		AuthRateLimitEventUnblockSubnet:   cluster.PriorityHigh,
		AuthRateLimitEventFailureCount:    cluster.PriorityNormal,
		AuthRateLimitEventUsernameFailure: cluster.PriorityLow,
		AuthRateLimitEventUsernameSuccess: cluster.PriorityLow,
		"SOMETHING_NEW":                   cluster.PriorityNormal, // a type this build does not know
	} {
		if got := eventPriority(AuthRateLimitEvent{Type: typ}); got != want {
			t.Errorf("%s: priority %s, want %s", typ, name(got), name(want))
		}
	}
}

// Peers ignore an auth event sent more than five minutes ago
// (HandleClusterEvent), so the cluster's gossip queue gains nothing by holding
// more than it sends in that time (see maxQueuedBroadcasts).
func TestAudit_PeersIgnoreAuthEventsOlderThanFiveMinutes(t *testing.T) {
	receiver := &ClusterAuthRateLimiter{limiter: newAuditLimiter(t, config.ServerAuthRateLimitConfig{}),
		logger: discardLogger(), nodeID: "node-b"}
	now := time.Now()
	for ip, age := range map[string]time.Duration{"203.0.113.7": 4 * time.Minute, "203.0.113.8": 6 * time.Minute} {
		data, err := encodeEvent(AuthRateLimitEvent{Type: AuthRateLimitEventBlockIP, IP: ip, NodeID: "node-a",
			Timestamp: now.Add(-age), BlockedUntil: now.Add(30 * time.Minute), FailureCount: 50, FirstFailure: now.Add(-age)})
		if err != nil {
			t.Fatal(err)
		}
		receiver.HandleClusterEvent(data)
	}
	peer := receiver.limiter
	peer.ipMu.RLock()
	defer peer.ipMu.RUnlock()
	if peer.blockedIPs["203.0.113.7"] == nil {
		t.Error("the peer ignored a block sent four minutes ago")
	}
	if peer.blockedIPs["203.0.113.8"] != nil {
		t.Error("the peer applied a block sent six minutes ago")
	}
}

// Peers drop an event about a username longer than maxAuthGossipUsernameLen
// (sanitizeEvent). The sender sent it anyway, and go-smtp accepts usernames of
// about 1.5 KB in AUTH: up to about 700 bytes the event was gossiped, longer it
// went to every member over TCP on a goroutine of its own. The sender now
// drops it and counts it. The address's FAILURE_COUNT still goes, and a
// username peers take keeps its events: a failed AUTH queues a FAILURE_COUNT
// and a USERNAME_FAILURE, a successful one a USERNAME_SUCCESS.
func TestAudit_UsernameLongerThanPeersAcceptIsNotGossiped(t *testing.T) {
	m := metrics.New("test_" + generateTraceID())
	limiter, err := NewAuthRateLimiter(config.ServerAuthRateLimitConfig{
		Enabled: true, MaxAttemptsPerIP: 50, MaxAttemptsPerUsername: 100, DelayStartThreshold: 3,
		ClusterSyncEnabled: true, SyncBlocks: true, SyncFailureCounts: true,
	}, discardLogger(), m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limiter.Shutdown)
	cl := &ClusterAuthRateLimiter{limiter: limiter, cluster: gossipNode(t, "node-a").Scoped("submission"),
		logger: discardLogger(), nodeID: "node-a", maxQueueSize: 10000}
	limiter.SetClusterLimiter(cl)

	ctx := context.Background()
	tooLong := strings.Repeat("a", maxAuthGossipUsernameLen+1)
	longest := strings.Repeat("b", maxAuthGossipUsernameLen) // peers take it
	limiter.RecordAuthAttempt(ctx, "203.0.113.7", tooLong, false)
	limiter.RecordAuthAttempt(ctx, "203.0.113.8", tooLong, true)
	limiter.RecordAuthAttempt(ctx, "203.0.113.9", longest, false)
	limiter.RecordAuthAttempt(ctx, "203.0.113.10", longest, true)

	cl.queueMu.Lock()
	var queued []string
	for _, e := range cl.broadcastQueue {
		queued = append(queued, string(e.Type)+" "+e.IP+e.Username)
	}
	cl.queueMu.Unlock()
	want := []string{"FAILURE_COUNT 203.0.113.7", "FAILURE_COUNT 203.0.113.9", "USERNAME_FAILURE " + longest,
		"USERNAME_SUCCESS " + longest}
	if strings.Join(queued, "\n") != strings.Join(want, "\n") {
		t.Errorf("queued for the cluster:\n%s\nwant:\n%s", strings.Join(queued, "\n"), strings.Join(want, "\n"))
	}
	if got := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues("auth_rate_limit", "username_too_long")); got != 2 {
		t.Errorf("drops counted as username_too_long: %v, want 2", got)
	}

	// The limit is the receivers': an event they would take still fits it.
	e := AuthRateLimitEvent{Type: AuthRateLimitEventUsernameFailure, Username: longest, Timestamp: time.Now(), NodeID: "node-a"}
	data, err := encodeEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AuthRateLimitEvent
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !(&ClusterAuthRateLimiter{limiter: limiter, logger: discardLogger()}).sanitizeEvent(&decoded) {
		t.Error("peers refuse a username of maxAuthGossipUsernameLen bytes")
	}
}

// gossipNode starts a one-node cluster on 127.0.0.1 and shuts it down after the
// test. Tests take its queued gossip with GetBroadcasts and hand it to another
// node's NotifyMsg, as memberlist would.
func gossipNode(t *testing.T, name string) *cluster.Cluster {
	t.Helper()
	c, err := cluster.NewCluster(cluster.Config{NodeName: name, BindAddr: "127.0.0.1",
		BindPort: freeGossipPort(t), Logger: discardLogger()})
	if err != nil {
		t.Fatalf("cluster %s: %v", name, err)
	}
	t.Cleanup(func() { c.Shutdown() })
	return c
}

// freeGossipPort finds a port free for both TCP and UDP on 127.0.0.1, as
// memberlist binds both.
func freeGossipPort(t *testing.T) int {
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
