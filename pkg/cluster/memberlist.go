package cluster

import (
	"context"
	"io"
	"strings"

	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"log/slog"

	"github.com/hashicorp/memberlist"

	"migadu/mizu/pkg/concurrency"
	"migadu/mizu/pkg/metrics"
)

// MessageType identifies the type of gossip message
type MessageType byte

const (
	MessageTypeConnectionState MessageType = iota
	MessageTypeRateLimit
	MessageTypeAuthRateLimit
)

// String names the message type as logs and metrics show it.
func (t MessageType) String() string {
	switch t {
	case MessageTypeConnectionState:
		return "connection_state"
	case MessageTypeRateLimit:
		return "rate_limit"
	case MessageTypeAuthRateLimit:
		return "auth_rate_limit"
	default:
		return "type_" + strconv.Itoa(int(t))
	}
}

// GossipMessage is the envelope for all gossip messages
type GossipMessage struct {
	Type MessageType `json:"type"`
	// Scope names the [[server]] the message belongs to, so that a node
	// running several servers routes it to the matching one. Empty for a
	// process-wide (unscoped) sender.
	Scope string `json:"scope,omitempty"`
	// Node is the sender's node name (LocalNodeName).
	Node string `json:"node,omitempty"`
	// Seq orders one sender's snapshots of one type and scope: a receiver
	// drops a snapshot whose Seq is not above the last one it handled from
	// that sender (see Cluster.deliver). Zero on events, which are not
	// ordered. Node and Seq are empty from a build that predates them, and a
	// build that predates them ignores them.
	Seq     int64           `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// StateDelegate defines the interface for state synchronization
type StateDelegate interface {
	GetState() []byte
	MergeState(data []byte)
}

// EventDelegate defines the interface for cluster membership events.
// memberlist calls these with its node lock held for writing: an
// implementation must not read the member list or broadcast (see NotifyJoin).
type EventDelegate interface {
	NotifyJoin(node *memberlist.Node)
	NotifyLeave(node *memberlist.Node)
	NotifyUpdate(node *memberlist.Node)
}

// Cluster manages memberlist-based cluster membership and gossip
type Cluster struct {
	ml               *memberlist.Memberlist
	broadcasts       *memberlist.TransmitLimitedQueue
	reliableInFlight sync.Map // handlerKey -> *atomic.Bool: a large direct send is in progress
	logger           *slog.Logger
	handlersMu       sync.RWMutex
	handlers         map[handlerKey]func(data []byte) // per message type and server scope
	stateDelegates   map[string]StateDelegate         // per server scope, guarded by handlersMu
	eventDelegates   map[string]EventDelegate         // per server scope, guarded by handlersMu
	dropWarnings     dropWarnings                     // rate-limits the warnings about dropped messages

	// The gossip queue (see send and enqueue). queueMu is held around every
	// call into broadcasts, so queued, which Finished updates, is only ever
	// touched under it.
	queueMu        sync.Mutex
	queued         map[string]*broadcast // our messages on the queue, by name
	unnamed        atomic.Uint64         // numbers the names of events without a subject
	reliableEvents atomic.Int32          // large events being sent, at most maxReliableEventSends
	queueFullDrops atomic.Int64          // dropped since the last warning about them
	sendBusyDrops  atomic.Int64          // dropped since the last warning about them
	// sendReliable sends one large message to one member; nil is memberlist's
	// SendReliable. Tests stand in a slow peer with it.
	sendReliable func(node *memberlist.Node, msg []byte) error

	// starting is true from NewCluster until ServersRegistered (at the latest
	// until serversRegisteredDeadline, see stillStarting): a drop for a scope
	// nothing here handles is expected then, not a mismatch.
	starting atomic.Bool
	now      func() time.Time // the clock drops are judged by; nil is time.Now

	// Snapshot ordering (see deliver)
	seq     seqSource                      // numbers the snapshots this node sends
	orderMu sync.Mutex                     // guards order; never held while a handler runs
	order   map[snapshotKey]*snapshotOrder // per sender, type and scope

	// Leader election
	leader    string
	leaderMtx sync.RWMutex
	metrics   *metrics.Metrics // optional; publishes the cluster leader gauge

	// Membership confirmation (see membershipConfirmed)
	peers             []string
	startedAt         time.Time
	leaderGracePeriod time.Duration
	rejoinInterval    time.Duration
	sawPeer           bool // guarded by leaderMtx; true once another member has been seen
	// expected is how many nodes the peers list describes, this one included
	// (see clusterSize). Set once, before anything reads it.
	expected int

	// Lifecycle
	done         chan struct{} // Closed on Shutdown to stop background goroutines
	shutdownOnce sync.Once     // Ensures Shutdown runs exactly once
}

// Config holds configuration for creating a cluster
type Config struct {
	NodeName      string   // This node's name (defaults to hostname)
	BindAddr      string   // Address to bind to (e.g., "0.0.0.0")
	BindPort      int      // Port to bind to for memberlist (default: 7946)
	Peers         []string // Other cluster nodes to connect to (e.g., ["node1:7946", "node2:7946"])
	SecretKey     []byte   // 32-byte encryption key for gossip protocol (AES-256)
	Logger        *slog.Logger
	StateDelegate StateDelegate
	EventDelegate EventDelegate

	// LeaderGracePeriod is how long a node that has peers configured but has not
	// reached any of them waits before it may act as leader (default 1 minute).
	LeaderGracePeriod time.Duration
	// RejoinInterval is how often a node that is alone retries joining its
	// configured peers (default 15 seconds).
	RejoinInterval time.Duration
}

const (
	defaultLeaderGracePeriod = time.Minute
	defaultRejoinInterval    = 15 * time.Second
)

// NewCluster creates a new cluster instance with memberlist
func NewCluster(cfg Config) (*Cluster, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	cluster := &Cluster{
		logger:            cfg.Logger,
		done:              make(chan struct{}),
		queued:            make(map[string]*broadcast),
		peers:             cfg.Peers,
		startedAt:         time.Now(),
		leaderGracePeriod: cfg.LeaderGracePeriod,
		rejoinInterval:    cfg.RejoinInterval,
	}
	if cluster.leaderGracePeriod <= 0 {
		cluster.leaderGracePeriod = defaultLeaderGracePeriod
	}
	if cfg.StateDelegate != nil {
		cluster.setStateDelegate("", cfg.StateDelegate)
	}
	if cfg.EventDelegate != nil {
		cluster.setEventDelegate("", cfg.EventDelegate)
	}
	if cluster.rejoinInterval <= 0 {
		cluster.rejoinInterval = defaultRejoinInterval
	}
	// The join below runs before any server has registered (ServersRegistered).
	cluster.starting.Store(true)

	// Create memberlist configuration
	mlConfig := memberlist.DefaultLANConfig()

	// Set event delegate for cluster membership events
	mlConfig.Events = cluster

	// Set node name
	if cfg.NodeName != "" {
		mlConfig.Name = cfg.NodeName
	}

	// Set bind address and port
	if cfg.BindAddr != "" {
		mlConfig.BindAddr = cfg.BindAddr
	}
	if cfg.BindPort > 0 {
		mlConfig.BindPort = cfg.BindPort
	}

	// Enable gossip encryption and authentication if secret key is provided
	if len(cfg.SecretKey) > 0 {
		if len(cfg.SecretKey) != 32 {
			return nil, fmt.Errorf("secret key must be exactly 32 bytes, got %d", len(cfg.SecretKey))
		}
		mlConfig.SecretKey = cfg.SecretKey
		mlConfig.GossipVerifyIncoming = true // Verify all incoming gossip messages
		mlConfig.GossipVerifyOutgoing = true // Sign all outgoing gossip messages
		cfg.Logger.Info("Gossip encryption and authentication enabled (AES-256)")
	} else {
		cfg.Logger.Warn("Gossip encryption DISABLED - cluster communication is INSECURE")
	}

	// Set delegate for custom gossip messages
	mlConfig.Delegate = cluster

	// Disable memberlist's built-in logging
	mlConfig.LogOutput = &logWriter{logger: cfg.Logger}

	// Create broadcast queue for efficient message distribution
	// Initialize this BEFORE creating memberlist to avoid races
	cluster.broadcasts = &memberlist.TransmitLimitedQueue{
		// memberlist asks this, from its own goroutines, only while a message
		// is queued; nothing is queued until ml is set (see the anchor below),
		// so the read needs no lock.
		NumNodes: func() int {
			if cluster.ml == nil {
				return 0
			}
			return cluster.ml.NumMembers()
		},
		RetransmitMult: 3, // Retransmit to 3x nodes for reliability
	}

	// Create memberlist - this can immediately trigger callbacks like NotifyJoin
	// so all cluster fields must be initialized before this point
	ml, err := memberlist.Create(mlConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create memberlist: %w", err)
	}

	// Assign ml - use lock to ensure updateLeader() sees this write
	cluster.leaderMtx.Lock()
	cluster.ml = ml
	cluster.leaderMtx.Unlock()

	// Only now the queue's anchor (see queueAnchor). memberlist answers pings
	// from inside Create on, and each answer asks GetBroadcasts for gossip to
	// piggyback; with the queue empty memberlist returns before it asks
	// NumNodes, and every later call takes the queue's lock after this one.
	// Queued before Create, the anchor made NumNodes read ml while NewCluster
	// was setting it.
	cluster.queueMu.Lock()
	cluster.broadcasts.QueueBroadcast(queueAnchor{})
	cluster.queueMu.Unlock()

	// The majority a leader needs is counted from the peers list: one node per
	// distinct entry, less entries that name this node (memberlist tolerates
	// joining yourself). Join still gets the list as written.
	localIPs := map[string]bool{ml.LocalNode().Addr.String(): true}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				localIPs[ipNet.IP.String()] = true
			}
		}
	}
	size, self := clusterSize(cfg.Peers, localIPs, int(ml.LocalNode().Port), lookupPeer)
	cluster.leaderMtx.Lock()
	cluster.expected = size
	cluster.leaderMtx.Unlock()
	if len(self) > 0 {
		cfg.Logger.Warn("cluster peers list names this node - not counted as a peer", "entries", self)
	}
	if len(cfg.Peers) > 0 {
		cfg.Logger.Info("cluster size taken from the peers list",
			"nodes", size, "peers_entries", len(cfg.Peers))
	}

	// Join peers if provided
	if len(cluster.peers) > 0 {
		_, err := ml.Join(cluster.peers)
		if err != nil {
			cfg.Logger.Warn("Failed to join some peers", "error", err)
			// Don't fail completely - we might be the first node
		}

		// memberlist never retries a join. Without this, nodes restarted at the
		// same moment can each miss the other's listener and stay one-member
		// clusters - every one of them leader - until the next restart.
		concurrency.SafeGo(cfg.Logger, "cluster-rejoin", cluster.rejoinLoop)
	}

	// Initialize leader election
	cluster.updateLeader()

	// Start periodic leader check to handle failures (every second)
	concurrency.SafeGo(cfg.Logger, "cluster-leader-ticker", func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-cluster.done:
				return
			case <-ticker.C:
				cluster.updateLeader()
			}
		}
	})

	cfg.Logger.Info("Cluster started",
		"node_name", ml.LocalNode().Name,
		"bind_addr", mlConfig.BindAddr,
		"bind_port", mlConfig.BindPort,
		"members", ml.NumMembers(),
		"leader", cluster.GetLeader(),
		"is_leader", cluster.IsLeader())

	return cluster, nil
}

// SetStateDelegate sets the unscoped state delegate for the cluster. A process
// with several servers must use Scoped instead.
func (c *Cluster) SetStateDelegate(delegate StateDelegate) {
	c.setStateDelegate("", delegate)
}

// SetEventDelegate sets the unscoped event delegate for the cluster. A process
// with several servers must use Scoped instead.
func (c *Cluster) SetEventDelegate(delegate EventDelegate) {
	c.setEventDelegate("", delegate)
}

func (c *Cluster) setStateDelegate(scope string, delegate StateDelegate) {
	c.handlersMu.Lock()
	defer c.handlersMu.Unlock()
	if c.stateDelegates == nil {
		c.stateDelegates = make(map[string]StateDelegate)
	}
	c.stateDelegates[scope] = delegate
}

func (c *Cluster) setEventDelegate(scope string, delegate EventDelegate) {
	c.handlersMu.Lock()
	defer c.handlersMu.Unlock()
	if c.eventDelegates == nil {
		c.eventDelegates = make(map[string]EventDelegate)
	}
	c.eventDelegates[scope] = delegate
}

// stateDelegatesSnapshot copies the registered state delegates so they can be
// called without holding handlersMu.
func (c *Cluster) stateDelegatesSnapshot() map[string]StateDelegate {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	out := make(map[string]StateDelegate, len(c.stateDelegates))
	for scope, d := range c.stateDelegates {
		out[scope] = d
	}
	return out
}

// eventDelegatesSnapshot copies the registered event delegates so they can be
// called without holding handlersMu.
func (c *Cluster) eventDelegatesSnapshot() []EventDelegate {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	out := make([]EventDelegate, 0, len(c.eventDelegates))
	for _, d := range c.eventDelegates {
		out = append(out, d)
	}
	return out
}

// handlerKey identifies who a gossip message is for: its type, and the
// [[server]] scope it was sent under.
type handlerKey struct {
	kind  MessageType
	scope string
}

func (c *Cluster) registerHandler(kind MessageType, scope string, handler func(data []byte)) {
	c.handlersMu.Lock()
	defer c.handlersMu.Unlock()
	if c.handlers == nil {
		c.handlers = make(map[handlerKey]func(data []byte))
	}
	c.handlers[handlerKey{kind, scope}] = handler
}

func (c *Cluster) handlerFor(kind MessageType, scope string) func(data []byte) {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	return c.handlers[handlerKey{kind, scope}]
}

// RegisterConnectionStateHandler registers the unscoped handler for connection
// state gossip. A process with several servers must use Scoped instead.
func (c *Cluster) RegisterConnectionStateHandler(handler func(data []byte)) {
	c.registerHandler(MessageTypeConnectionState, "", handler)
}

// RegisterRateLimitHandler registers the unscoped handler for rate limit gossip
func (c *Cluster) RegisterRateLimitHandler(handler func(data []byte)) {
	c.registerHandler(MessageTypeRateLimit, "", handler)
}

// RegisterAuthRateLimitHandler registers the unscoped handler for auth rate limit gossip
func (c *Cluster) RegisterAuthRateLimitHandler(handler func(data []byte)) {
	c.registerHandler(MessageTypeAuthRateLimit, "", handler)
}

// BroadcastConnectionState broadcasts a connection state snapshot to the cluster
func (c *Cluster) BroadcastConnectionState(data []byte) error {
	return c.send(MessageTypeConnectionState, "", data, asSnapshot)
}

// BroadcastRateLimit broadcasts a rate limit snapshot to the cluster
func (c *Cluster) BroadcastRateLimit(data []byte) error {
	return c.send(MessageTypeRateLimit, "", data, asSnapshot)
}

// BroadcastAuthRateLimit broadcasts one auth rate limit event to the cluster.
// subject names what the event is about - for the auth limiter, its type and
// the address, subnet or account: a newer event with the same subject replaces
// one still waiting on the gossip queue (see send). An event without a subject
// is never replaced. prio decides how soon a filling queue refuses the event.
func (c *Cluster) BroadcastAuthRateLimit(subject string, prio Priority, data []byte) error {
	return c.send(MessageTypeAuthRateLimit, "", data, asEvent(subject, prio))
}

// Priority decides which events a filling gossip queue refuses first: a new
// event is refused once the queue holds its priority's share of
// maxQueuedBroadcasts, unless it replaces a queued event of its name (see
// enqueue). It does not change the order in which queued messages are sent.
// The zero value is PriorityLow, and a value this build does not know counts
// as low too, so an event whose sender left it unset is refused first.
type Priority int

const (
	// PriorityLow is refused once the queue is half full: events that only
	// feed statistics at peers.
	PriorityLow Priority = iota
	// PriorityNormal is refused once the queue is three quarters full.
	PriorityNormal
	// PriorityHigh is refused only when the queue is full: events that change
	// what peers enforce, such as blocks and unblocks.
	PriorityHigh
)

// queueLimit is how many messages the gossip queue may already hold for a new
// event of priority p to be queued. A priority this build does not know is
// low.
func (p Priority) queueLimit() int {
	switch p {
	case PriorityHigh:
		return maxQueuedBroadcasts
	case PriorityNormal:
		return maxQueuedBroadcasts * 3 / 4
	default:
		return maxQueuedBroadcasts / 2
	}
}

// Scoped returns a view of the cluster for one [[server]]. Messages broadcast
// through it are tagged with the scope and delivered only to handlers
// registered under the same scope on the receiving node.
//
// There used to be a single handler slot per message type for the whole
// process: with two servers on a node, the last to register received both
// servers' gossip (mixing their connection counts, rate-limit windows and auth
// blocks) and the other received none.
func (c *Cluster) Scoped(scope string) *ScopedCluster {
	return &ScopedCluster{c: c, scope: scope}
}

// ScopedCluster is a per-server view of a Cluster. See Cluster.Scoped.
type ScopedCluster struct {
	c     *Cluster
	scope string
}

func (s *ScopedCluster) RegisterConnectionStateHandler(handler func(data []byte)) {
	s.c.registerHandler(MessageTypeConnectionState, s.scope, handler)
}

func (s *ScopedCluster) RegisterRateLimitHandler(handler func(data []byte)) {
	s.c.registerHandler(MessageTypeRateLimit, s.scope, handler)
}

func (s *ScopedCluster) RegisterAuthRateLimitHandler(handler func(data []byte)) {
	s.c.registerHandler(MessageTypeAuthRateLimit, s.scope, handler)
}

func (s *ScopedCluster) BroadcastConnectionState(data []byte) error {
	return s.c.send(MessageTypeConnectionState, s.scope, data, asSnapshot)
}

func (s *ScopedCluster) BroadcastRateLimit(data []byte) error {
	return s.c.send(MessageTypeRateLimit, s.scope, data, asSnapshot)
}

// BroadcastAuthRateLimit broadcasts one auth rate limit event for this server;
// see Cluster.BroadcastAuthRateLimit for subject and prio.
func (s *ScopedCluster) BroadcastAuthRateLimit(subject string, prio Priority, data []byte) error {
	return s.c.send(MessageTypeAuthRateLimit, s.scope, data, asEvent(subject, prio))
}

// SetStateDelegate registers this server's push/pull state delegate. State is
// exchanged per scope, so each server syncs with its counterpart on the peer.
func (s *ScopedCluster) SetStateDelegate(delegate StateDelegate) {
	s.c.setStateDelegate(s.scope, delegate)
}

// SetEventDelegate registers this server's membership event delegate. Every
// registered delegate is notified of every membership event.
func (s *ScopedCluster) SetEventDelegate(delegate EventDelegate) {
	s.c.setEventDelegate(s.scope, delegate)
}

// NumMembers and LocalNodeName are not per-server; they pass through to the
// cluster.
func (s *ScopedCluster) NumMembers() int       { return s.c.NumMembers() }
func (s *ScopedCluster) LocalNodeName() string { return s.c.LocalNodeName() }

// ServersRegistered tells the cluster that every [[server]] of this process has
// registered its handlers and state delegates. memberlist joins the peers
// inside NewCluster, before any server exists, so until this call their state
// and gossip find nothing to take them as a matter of course: such a drop is
// logged at Debug and, once SetMetrics has attached the metrics, counted as
// reason "starting" (the join's own push/pull comes before that and is not
// counted). After it, a drop means the nodes' [[server]] names or settings
// differ, and is warned about. A process that never calls it is warned about
// once, at the first drop serversRegisteredDeadline after NewCluster, and its
// servers count as registered from then on.
func (c *Cluster) ServersRegistered() {
	c.starting.Store(false)
}

// Members returns the list of cluster members
func (c *Cluster) Members() []*memberlist.Node {
	return c.ml.Members()
}

// NumMembers returns the number of cluster members
func (c *Cluster) NumMembers() int {
	return c.ml.NumMembers()
}

// LocalNode returns the local node
func (c *Cluster) LocalNode() *memberlist.Node {
	return c.ml.LocalNode()
}

// LocalNodeName returns this node's stable name, used to attribute gossiped
// state (e.g. rate-limit counts) to their source peer.
func (c *Cluster) LocalNodeName() string {
	return c.ml.LocalNode().Name
}

// localName is LocalNodeName, or "" while memberlist is not up.
func (c *Cluster) localName() string {
	c.leaderMtx.RLock()
	ml := c.ml
	c.leaderMtx.RUnlock()
	if ml == nil {
		return ""
	}
	return ml.LocalNode().Name
}

// Shutdown gracefully shuts down the cluster.
// It first stops background goroutines, then gracefully leaves the cluster
// (notifying peers), and finally shuts down the memberlist transport.
// This method is idempotent — calling it multiple times is safe.
func (c *Cluster) Shutdown() error {
	var err error
	c.shutdownOnce.Do(func() {
		// Stop background goroutines (leader ticker)
		close(c.done)

		if c.ml != nil {
			// Gracefully leave the cluster so peers get a departure notification
			// instead of detecting this node as failed via failure detection.
			// Use a 5-second timeout to avoid blocking shutdown indefinitely.
			if leaveErr := c.ml.Leave(5 * time.Second); leaveErr != nil {
				c.logger.Warn("Failed to gracefully leave cluster", "error", leaveErr)
			}
			err = c.ml.Shutdown()
		}
	})
	return err
}

// --- Leader Election ---

// IsLeader returns true if this node is the cluster leader
// Leader is determined by lexicographic ordering of node names (deterministic).
// No node is leader while its membership is unconfirmed (see membershipConfirmed).
func (c *Cluster) IsLeader() bool {
	c.leaderMtx.RLock()
	defer c.leaderMtx.RUnlock()
	if c.ml == nil {
		return false
	}
	return c.leader == c.ml.LocalNode().Name
}

// GetLeader returns the current leader node name
func (c *Cluster) GetLeader() string {
	c.leaderMtx.RLock()
	defer c.leaderMtx.RUnlock()
	return c.leader
}

// updateLeader determines cluster leader based on member list
// Leader = node with lexicographically smallest node name (deterministic)
func (c *Cluster) updateLeader() {
	c.leaderMtx.Lock()

	if c.ml == nil {
		c.leaderMtx.Unlock()
		return
	}

	members := c.ml.Members()
	if len(members) == 0 {
		c.leaderMtx.Unlock()
		return
	}

	if !c.canLead(len(members)) {
		// Stand down rather than keep a stale claim: whoever can still see a
		// majority is entitled to lead, and this node cannot tell whether that
		// is happening on the other side of a partition.
		hadLeader := c.leader
		c.leader = ""
		m := c.metrics
		localName := c.ml.LocalNode().Name
		c.leaderMtx.Unlock()

		if hadLeader != "" {
			c.logger.Warn("cluster: too few members visible to elect a leader - standing down",
				"previous_leader", hadLeader,
				"visible_members", len(members),
				"cluster_nodes", c.expected)
		}
		if m != nil && m.ClusterLeader != nil {
			m.ClusterLeader.WithLabelValues(localName).Set(0)
		}
		return
	}

	// Sort members by node name lexicographically
	sort.Slice(members, func(i, j int) bool {
		return members[i].Name < members[j].Name
	})

	newLeader := members[0].Name
	localName := c.ml.LocalNode().Name
	oldLeader := c.leader
	changed := oldLeader != newLeader
	c.leader = newLeader
	m := c.metrics
	c.leaderMtx.Unlock()

	if changed {
		c.logger.Info("cluster leader changed",
			"old_leader", oldLeader,
			"new_leader", newLeader,
			"is_leader", newLeader == localName)
	}

	// Reflect leadership in the Prometheus gauge (1 = this node is leader).
	if m != nil && m.ClusterLeader != nil {
		v := 0.0
		if newLeader == localName {
			v = 1.0
		}
		m.ClusterLeader.WithLabelValues(localName).Set(v)
	}
}

// canLead reports whether this node's view of the cluster is good enough to act
// as leader. Must be called with leaderMtx held.
//
// Leadership is the only thing standing between a node and the certificate
// authority, so a node that cannot see the cluster must not claim it. Two
// different situations have to be told apart:
//
//   - It has never seen a peer. It is the only member it knows of, and the
//     smallest name in a list of one is its own, so it would elect itself on no
//     evidence. It waits. After leaderGracePeriod it proceeds anyway: a node
//     whose peers really are absent — a fresh cluster, a single-node install
//     with stale config — must still be able to obtain certificates.
//
//   - It has seen the cluster and now sees less of it. That is a partition or a
//     mass failure, and it cannot tell which. A majority is required, so that at
//     most one side of a partition has a leader. The minority keeps serving what
//     it holds; only issuing and renewing stop, and those have weeks of slack.
func (c *Cluster) canLead(numMembers int) bool {
	if len(c.peers) == 0 {
		return true
	}

	if c.sawPeer {
		return numMembers >= c.quorum()
	}

	switch {
	case numMembers > 1:
		c.logger.Info("cluster membership confirmed", "members", numMembers)
		c.sawPeer = true
		return true
	case time.Since(c.startedAt) >= c.leaderGracePeriod:
		c.logger.Warn("no configured peer reachable - proceeding as a single-node cluster",
			"peers", c.peers,
			"waited", c.leaderGracePeriod)
		return true
	default:
		return false
	}
}

// quorum is the number of visible members a leader needs: a majority of the
// cluster the peers list describes, counting this node.
func (c *Cluster) quorum() int {
	return c.expected/2 + 1
}

// missingPeerWarnInterval is how often a node that keeps missing members says so.
const missingPeerWarnInterval = 10 * time.Minute

// rejoinLoop retries joining the configured peers for as long as any of them
// is missing. memberlist drops a dead node after 30s and never reconnects it on
// its own, so this is what heals a partition once the network is back - and
// retrying only while alone was not enough: a partition that left no side alone
// (two and two) never healed, and with a majority required to lead, the whole
// cluster stayed leaderless until a restart.
//
// A successful join is not logged here: memberlist calls a join successful as
// soon as one live peer answers, so with a node down every retry "succeeds".
// NotifyJoin logs each member that actually comes back. What is logged is a
// member missing for longer than the startup grace - a peer with the wrong
// port or gossip key is otherwise silent - repeated every
// missingPeerWarnInterval while it lasts.
func (c *Cluster) rejoinLoop() {
	ticker := time.NewTicker(c.rejoinInterval)
	defer ticker.Stop()

	var missingSince, lastWarn time.Time
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			members := c.ml.NumMembers()
			if members >= c.expected {
				if !lastWarn.IsZero() {
					c.logger.Info("cluster membership complete again", "members", members)
				}
				missingSince, lastWarn = time.Time{}, time.Time{}
				continue
			}

			if missingSince.IsZero() {
				missingSince = time.Now()
			}
			if time.Since(missingSince) >= c.leaderGracePeriod && time.Since(lastWarn) >= missingPeerWarnInterval {
				c.logger.Warn("cluster members missing - retrying the join",
					"members", members, "expected", c.expected,
					"missing_for", time.Since(missingSince).Round(time.Second), "peers", c.peers)
				lastWarn = time.Now()
			}

			if _, err := c.ml.Join(c.peers); err != nil {
				c.logger.Debug("cluster rejoin failed", "peers", c.peers, "error", err)
			}
		}
	}
}

// peerLookupTimeout bounds each name lookup clusterSize makes at start.
const peerLookupTimeout = 2 * time.Second

func lookupPeer(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), peerLookupTimeout)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// clusterSize works out how many nodes a peers list describes, this node
// included: one per distinct entry, plus one. Entries are compared after
// normalising - lower case, the port made explicit, an IP in canonical form -
// so "192.0.2.2" and "192.0.2.2:7946" are one peer. Names are resolved for one
// purpose only: an entry whose every address is this node's, at this node's
// port, is this node and is not counted. One that does not resolve is counted:
// a peer that cannot be resolved is still a peer.
//
// Counting anything cleverer than entries went wrong every way it was tried.
// Counting resolved addresses made a dual-stack peer (A and AAAA) two nodes;
// flooring at the most members ever seen kept a decommissioned node in the
// count until every survivor was restarted. So the rule is plain, and it holds
// for the one way the list should be written - every other node once, by
// address, which is what the ansible template does. One DNS name for the whole
// cluster counts as one peer and undercounts the majority; do not use one.
//
// self lists the entries that name this node.
func clusterSize(peers []string, localIPs map[string]bool, localPort int, lookup func(string) ([]net.IP, error)) (size int, self []string) {
	distinct := make(map[string]bool)
	for _, peer := range peers {
		host, port := peer, localPort // memberlist's default is its own bind port
		if h, p, err := net.SplitHostPort(peer); err == nil {
			host = h
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
		host = strings.ToLower(host)

		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
			ips = []net.IP{ip}
		} else if resolved, err := lookup(host); err == nil {
			ips = resolved
		}

		isSelf := port == localPort && len(ips) > 0
		for _, ip := range ips {
			if !localIPs[ip.String()] {
				isSelf = false
				break
			}
		}
		if isSelf {
			self = append(self, peer)
			continue
		}
		distinct[net.JoinHostPort(host, strconv.Itoa(port))] = true
	}
	return len(distinct) + 1, self
}

// SetMetrics attaches the metrics instance so the cluster can publish the
// leader gauge, and immediately reflects the current leadership state.
func (c *Cluster) SetMetrics(m *metrics.Metrics) {
	c.leaderMtx.Lock()
	c.metrics = m
	c.leaderMtx.Unlock()
	c.updateLeader()
}

// --- Memberlist Delegate Interface Implementation ---

// NodeMeta is used to retrieve meta-data about the current node
func (c *Cluster) NodeMeta(limit int) []byte {
	// Could include node metadata here (e.g., version, capabilities)
	return []byte{}
}

// NotifyMsg is called when a user-data message is received
func (c *Cluster) NotifyMsg(data []byte) {
	var msg GossipMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		c.logger.Warn("Failed to unmarshal gossip message", "error", err)
		return
	}

	switch msg.Type {
	case MessageTypeConnectionState, MessageTypeRateLimit, MessageTypeAuthRateLimit:
		// Delivered only to the handler registered under the sender's scope: a
		// message from a server this node does not run is dropped, and said so.
		// starting is read first: false means every handler was registered
		// before the lookup, so a miss is not a server still on its way.
		starting := c.starting.Load()
		handler := c.handlerFor(msg.Type, msg.Scope)
		if handler == nil {
			c.droppedGossip(&msg, starting)
			return
		}
		c.deliver(&msg, handler)
	default:
		c.logger.Warn("Unknown gossip message type", "type", uint8(msg.Type))
	}
}

// GetBroadcasts is called when user data messages can be broadcast: by gossip,
// and to piggyback on every ping and ack. It holds queueMu, as every use of the
// queue does (see enqueue), and offers the queue less room than the anchor
// takes, which memberlist never comes near (one UDP packet).
func (c *Cluster) GetBroadcasts(overhead, limit int) [][]byte {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	return c.broadcasts.GetBroadcasts(overhead, min(limit, queueAnchorSize-1))
}

// LocalState is used for state synchronization on node join
//
// The state is a JSON object of server scope -> that server's state, so a node
// running several servers syncs each with its counterpart on the peer.
func (c *Cluster) LocalState(join bool) []byte {
	delegates := c.stateDelegatesSnapshot()
	if len(delegates) == 0 {
		return []byte{}
	}
	states := make(map[string][]byte, len(delegates))
	for scope, d := range delegates {
		states[scope] = d.GetState()
	}
	buf, err := json.Marshal(states)
	if err != nil {
		c.logger.Warn("Failed to marshal local cluster state", "error", err)
		return []byte{}
	}
	return buf
}

// MergeRemoteState is called to merge state from a remote node
// State for a scope this node does not run is dropped, and said so.
func (c *Cluster) MergeRemoteState(buf []byte, join bool) {
	if len(buf) == 0 {
		return
	}
	var states map[string][]byte
	if err := json.Unmarshal(buf, &states); err != nil {
		c.logger.Warn("Failed to unmarshal remote cluster state", "error", err,
			"hint", "the peer may run a build from before per-server state")
		return
	}
	starting := c.starting.Load() // before the snapshot, as in NotifyMsg
	delegates := c.stateDelegatesSnapshot()
	for scope, state := range states {
		if d := delegates[scope]; d != nil {
			d.MergeState(state)
		} else {
			c.droppedState(scope, delegates, starting)
		}
	}
}

// --- EventDelegate Interface Implementation ---

// NotifyJoin is called when a node joins the cluster
func (c *Cluster) NotifyJoin(node *memberlist.Node) {
	c.logger.Info("Node joined cluster",
		"node", node.Name,
		"addr", node.Address())

	// memberlist calls this with its node lock held for writing, and anything
	// that reads the member list waits on that lock: Members and NumMembers
	// (updateLeader), and LocalNode, from which send takes the sender's name. So
	// the leader is re-evaluated on a goroutine of its own, and no delegate may
	// broadcast from here.
	concurrency.SafeGo(c.logger, "cluster-update-leader-join", c.updateLeader)

	for _, d := range c.eventDelegatesSnapshot() {
		d.NotifyJoin(node)
	}
}

// NotifyLeave is called when a node leaves the cluster gracefully
func (c *Cluster) NotifyLeave(node *memberlist.Node) {
	c.logger.Warn("Node left cluster",
		"node", node.Name,
		"addr", node.Address())

	// Under memberlist's node lock, held for writing, as NotifyJoin: nothing
	// here may read the member list or broadcast.
	concurrency.SafeGo(c.logger, "cluster-update-leader-leave", c.updateLeader)

	// Takes only orderMu, which is never held while a handler runs, so this
	// cannot wait on one.
	c.forgetSnapshotOrder(node.Name)

	for _, d := range c.eventDelegatesSnapshot() {
		d.NotifyLeave(node)
	}
}

// NotifyUpdate is called when a node's metadata is updated
func (c *Cluster) NotifyUpdate(node *memberlist.Node) {
	c.logger.Debug("Node updated",
		"node", node.Name,
		"addr", node.Address())

	for _, d := range c.eventDelegatesSnapshot() {
		d.NotifyUpdate(node)
	}
}

// --- Received gossip: ordering and drops ---

// deliver hands a message to its handler, unless it is a snapshot no newer
// than one already handled from the same sender, type and scope.
//
// Snapshots travel two ways (see send): over UDP gossip, where a small one can
// wait on the queue and is retransmitted, and when large straight over TCP. An
// older snapshot can therefore arrive after a newer one, and handlers replace
// the sender's whole contribution with whatever arrived last. The stream's
// lock is held while the handler runs: memberlist calls NotifyMsg from its UDP
// handler and from TCP connections concurrently, and two copies arriving at
// once must not be applied out of order either. A message without a Seq or a
// sender - an event, which is not ordered, or one from a peer on an older
// build - is delivered as it comes.
func (c *Cluster) deliver(msg *GossipMessage, handler func(data []byte)) {
	if msg.Seq <= 0 || msg.Node == "" {
		handler(msg.Payload)
		return
	}
	order := c.snapshotOrderFor(snapshotKey{node: msg.Node, kind: msg.Type, scope: msg.Scope})
	order.mu.Lock()
	defer order.mu.Unlock()
	if msg.Seq <= order.last {
		// A repeat of the last one is memberlist retransmitting it, which it
		// does routinely; an older one was overtaken, or its sender's clock
		// went back (see seqSource).
		if msg.Seq < order.last {
			c.countDrop(msg.Type.String(), "stale")
		}
		c.logger.Debug("Dropping a cluster snapshot no newer than one already handled",
			"type", msg.Type.String(), "scope", msg.Scope, "from", msg.Node,
			"seq", msg.Seq, "last", order.last)
		return
	}
	order.last = msg.Seq
	handler(msg.Payload)
}

// snapshotKey identifies one stream of snapshots: one sender's snapshots of one
// message type for one server scope.
type snapshotKey struct {
	node  string
	kind  MessageType
	scope string
}

// snapshotOrder is how far one stream of snapshots has got.
type snapshotOrder struct {
	mu   sync.Mutex // held while a snapshot of the stream is checked and handled
	last int64      // Seq of the last snapshot handled
}

// snapshotOrderFor returns the ordering state of a stream, created with its
// first snapshot.
func (c *Cluster) snapshotOrderFor(key snapshotKey) *snapshotOrder {
	c.orderMu.Lock()
	defer c.orderMu.Unlock()
	if c.order == nil {
		c.order = make(map[snapshotKey]*snapshotOrder)
	}
	o := c.order[key]
	if o == nil {
		o = &snapshotOrder{}
		c.order[key] = o
	}
	return o
}

// forgetSnapshotOrder drops the ordering state of a node that left, which keeps
// it bounded by the cluster's size.
func (c *Cluster) forgetSnapshotOrder(node string) {
	c.orderMu.Lock()
	defer c.orderMu.Unlock()
	for key := range c.order {
		if key.node == node {
			delete(c.order, key)
		}
	}
}

// seqSource numbers the snapshots a node sends. A number is the wall clock in
// nanoseconds, or one more than the previous number where the clock has not
// moved past it (two snapshots within one tick, or a clock stepped back). So
// numbers strictly increase within a process, and keep rising across a
// restart - unless, after a restart the peers' failure detection did not
// notice (a crash and a restart within it), the wall clock reads earlier than
// the last number the node sent before it: the clock was stepped back, before
// or across the restart, and has not caught up. The peers then still hold the
// old numbers and drop the node's snapshots,
// counted as reason "stale" and logged at Debug, until its clock passes the
// last number they handled or they forget the node (NotifyLeave).
type seqSource struct {
	last atomic.Int64
}

// next returns the number for a snapshot sent at now, in Unix nanoseconds.
func (s *seqSource) next(now int64) int64 {
	for {
		last := s.last.Load()
		n := max(now, last+1)
		if s.last.CompareAndSwap(last, n) {
			return n
		}
	}
}

// serversRegisteredDeadline is how long after NewCluster a node may still be
// starting (see stillStarting). ServersRegistered ends a start; this ends one
// where the process never calls it, which would otherwise keep every drop at
// Debug for good, the mismatches the warning is for among them. A start takes
// seconds, and its slow steps are bounded: the join by memberlist's 10-second
// TCP timeout per unreachable peer, the S3 checks of the storage backend and
// of the certificate cache by 10 seconds each. Five minutes is far beyond any
// start that completes, so a node still starting by then was never told.
const serversRegisteredDeadline = 5 * time.Minute

// dropWarnInterval is how often a node repeats the warning about the gossip or
// state it drops for one message type and server scope, or about the messages
// it drops on their way out for one reason.
const dropWarnInterval = 10 * time.Minute

// dropKey is what that warning is rate-limited by: the message type ("state"
// for push/pull state) and the server scope, or for a drop on the way out the
// reason (queue_full, send_busy) alone.
type dropKey struct {
	kind  string
	scope string
}

// dropWarnings lets the warning about a dropped message through the first time
// for its type and scope, then at most once per dropWarnInterval. The scopes
// are the [[server]] names peers send, which bounds the map.
type dropWarnings struct {
	mu   sync.Mutex
	last map[dropKey]time.Time
}

// allow reports whether a drop for key at now is to be logged, and if so starts
// the interval again.
func (w *dropWarnings) allow(key dropKey, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if last, ok := w.last[key]; ok && now.Sub(last) < dropWarnInterval {
		return false
	}
	if w.last == nil {
		w.last = make(map[dropKey]time.Time)
	}
	w.last[key] = now
	return true
}

// clock returns the time drops are judged by: time.Now, unless a test set now.
func (c *Cluster) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// stillStarting reports whether a drop is to be put down to this node's servers
// still registering. starting is the flag as read before the handler lookup
// (see NotifyMsg). serversRegisteredDeadline after NewCluster, the start ends
// even if ServersRegistered never came: the first drop to find that warns, once,
// and the servers count as registered from then on.
func (c *Cluster) stillStarting(starting bool) bool {
	if !starting {
		return false
	}
	waited := c.clock().Sub(c.startedAt)
	if waited < serversRegisteredDeadline {
		return true
	}
	if c.starting.CompareAndSwap(true, false) {
		c.logger.Warn("cluster: ServersRegistered was never called - treating this node's servers as registered",
			"waited", waited.Round(time.Second),
			"hint", "the process must call it once its servers have registered their cluster handlers")
	}
	return false
}

// droppedGossip counts a message that no handler on this node takes, and warns
// about it (see dropWarnings) unless this node's servers are still registering
// (see ServersRegistered).
func (c *Cluster) droppedGossip(msg *GossipMessage, starting bool) {
	kind := msg.Type.String()
	if c.stillStarting(starting) {
		c.countDrop(kind, "starting")
		c.logger.Debug("cluster gossip dropped - this node's servers are not registered yet",
			"type", kind, "scope", msg.Scope, "from", msg.Node)
		return
	}
	c.countDrop(kind, "unknown_scope")
	if !c.dropWarnings.allow(dropKey{kind: kind, scope: msg.Scope}, c.clock()) {
		return
	}
	hint := "the sender may run a build from before per-server gossip"
	if msg.Scope != "" {
		hint = c.scopeHint(msg.Scope)
	}
	c.logger.Warn("cluster gossip for a server scope this node does not handle - dropped",
		"type", kind, "scope", msg.Scope, "from", msg.Node,
		"local_scopes", c.handlerScopes(msg.Type), "hint", hint)
}

// droppedState counts a push/pull state entry that no state delegate on this
// node takes, and warns about it (see dropWarnings) unless this node's servers
// are still registering (see ServersRegistered).
func (c *Cluster) droppedState(scope string, delegates map[string]StateDelegate, starting bool) {
	if c.stillStarting(starting) {
		c.countDrop("state", "starting")
		c.logger.Debug("cluster state dropped - this node's servers are not registered yet", "scope", scope)
		return
	}
	c.countDrop("state", "unknown_scope")
	if !c.dropWarnings.allow(dropKey{kind: "state", scope: scope}, c.clock()) {
		return
	}
	local := make([]string, 0, len(delegates))
	for s := range delegates {
		local = append(local, s)
	}
	sort.Strings(local)
	c.logger.Warn("cluster state for a server scope this node does not handle - dropped",
		"scope", scope, "local_scopes", local, "hint", c.scopeHint(scope))
}

// scopeHint names the likely cause of traffic for a scope nothing on this node
// takes: a server of that name running here without the feature, or else a
// name this node does not use.
func (c *Cluster) scopeHint(scope string) string {
	if c.runsScope(scope) {
		return "a server of that name runs here without this feature - [[server]] settings must match on every node of the cluster"
	}
	return "[[server]] names must match on every node of the cluster"
}

// runsScope reports whether anything is registered on this node under scope.
func (c *Cluster) runsScope(scope string) bool {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	if c.stateDelegates[scope] != nil || c.eventDelegates[scope] != nil {
		return true
	}
	for key := range c.handlers {
		if key.scope == scope {
			return true
		}
	}
	return false
}

// handlerScopes lists, sorted, the scopes this node has a handler of kind for.
func (c *Cluster) handlerScopes(kind MessageType) []string {
	c.handlersMu.RLock()
	defer c.handlersMu.RUnlock()
	var scopes []string
	for key := range c.handlers {
		if key.kind == kind {
			scopes = append(scopes, key.scope)
		}
	}
	sort.Strings(scopes)
	return scopes
}

// countDrop counts a dropped message or state entry, once metrics are attached.
func (c *Cluster) countDrop(kind, reason string) {
	c.leaderMtx.RLock()
	m := c.metrics
	c.leaderMtx.RUnlock()
	if m != nil && m.ClusterGossipDropped != nil {
		m.ClusterGossipDropped.WithLabelValues(kind, reason).Inc()
	}
}

// maxGossipMessageSize is the largest message handed to the UDP gossip queue.
// memberlist only ever transmits queued broadcasts that fit what is left of one
// UDP packet (UDPBufferSize 1400, minus its own framing, the compound-message
// header and encryption overhead) and never drops the ones that do not, so
// anything larger would sit in the queue forever. Kept comfortably below that.
const maxGossipMessageSize = 1024

// maxQueuedBroadcasts bounds the gossip queue (see enqueue), which refuses an
// event of lower Priority sooner. memberlist packs a few queued messages
// into each gossip packet, one packet to up to three peers every 200 ms, and a
// message leaves the queue only after RetransmitMult x ceil(log10(members+1))
// sends - three in a cluster of up to nine nodes. A two-node cluster drains
// about eight auth events a second, and peers ignore an auth event sent more
// than five minutes ago. A node whose peers stop answering goes on sending
// them queued messages: memberlist gossips to the members it holds alive or
// suspect, and to dead ones for GossipToTheDeadTime (30 s) after it declared
// them dead, and its pings to members it holds alive carry queued messages
// too. What it sends them is lost, and no drop is counted. Only after that
// does the queue stop draining.
const maxQueuedBroadcasts = 1024

// maxReliableEventSends bounds the events too large for the gossip queue that
// are being sent at once (see send). Each goes to every member over TCP, and
// memberlist waits up to TCPTimeout (10 s) for a member that does not answer.
const maxReliableEventSends = 32

// sendMode is what send makes of a message: a snapshot, or an event with the
// subject and priority its sender gives.
type sendMode struct {
	snapshot bool
	subject  string   // an event's: what it is about (see newBroadcast)
	prio     Priority // an event's: how soon a filling queue refuses it (see enqueue)
}

// asSnapshot is full state, where only the latest matters.
var asSnapshot = sendMode{snapshot: true}

// asEvent is one event about subject, of priority prio.
func asEvent(subject string, prio Priority) sendMode {
	return sendMode{subject: subject, prio: prio}
}

// send distributes one message to the cluster.
//
// Small messages ride on gossip: memberlist's queue, which sends each of them
// several times (see maxQueuedBroadcasts). Every message waits there under a
// name, and a newer message replaces a queued one of the same name instead of
// queueing behind it (see newBroadcast): a snapshot (full state, where only
// the latest matters) is named by its type and scope, an event by its type,
// scope and the subject its sender gives. memberlist finds a named message in
// a map; one without a name made it walk the whole queue, under the mutex that
// gossip and every ping and ack wait on. The queue is capped: it refuses
// events of lower priority first, and never a snapshot (see enqueue).
//
// Messages too large for a UDP packet are sent directly to every member over
// memberlist's reliable (TCP) channel, on a goroutine of their own. If the
// previous large snapshot of the same type and scope is still being sent, a
// new snapshot is skipped: they are periodic, so the next tick carries fresher
// state, and a slow peer must not make sends pile up. An event is sent once
// and never repeated, so one is dropped only when maxReliableEventSends large
// events are being sent already: counted as send_busy, and warned about.
//
// The two paths do not keep order: a small snapshot still on the gossip queue
// can arrive after a newer large one. Every message names its sender and a
// snapshot carries a sequence number, so the receiver drops the older one (see
// deliver). The message is marshalled once, so both paths carry the same.
func (c *Cluster) send(msgType MessageType, scope string, data []byte, mode sendMode) error {
	snapshot := mode.snapshot
	msg := GossipMessage{Type: msgType, Scope: scope, Node: c.localName(), Payload: json.RawMessage(data)}
	if snapshot {
		msg.Seq = c.seq.next(time.Now().UnixNano())
	}
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal message: %w", err)
	}

	if len(msgBytes) <= maxGossipMessageSize {
		c.enqueue(c.newBroadcast(msgType, scope, mode.subject, snapshot, msgBytes), mode)
		return nil
	}

	release := func() {}
	if snapshot {
		flag, _ := c.reliableInFlight.LoadOrStore(handlerKey{msgType, scope}, new(atomic.Bool))
		inFlight := flag.(*atomic.Bool)
		if !inFlight.CompareAndSwap(false, true) {
			c.logger.Debug("Skipping large cluster snapshot - previous send still in progress",
				"type", uint8(msgType), "bytes", len(msgBytes))
			return nil
		}
		release = func() { inFlight.Store(false) }
	} else {
		if c.reliableEvents.Add(1) > maxReliableEventSends {
			c.reliableEvents.Add(-1)
			c.countDrop(msgType.String(), "send_busy")
			c.warnOutgoingDrops(&c.sendBusyDrops, "send_busy", 1,
				"cluster gossip: too many large messages being sent - dropping",
				"limit", maxReliableEventSends,
				"hint", "a member is slow or unreachable: each large message waits up to 10s for every member that does not answer")
			return nil
		}
		release = func() { c.reliableEvents.Add(-1) }
	}

	concurrency.SafeGo(c.logger, "cluster-send-reliable", func() {
		defer release()

		c.leaderMtx.RLock()
		ml := c.ml
		c.leaderMtx.RUnlock()
		if ml == nil {
			return
		}
		sendReliable := c.sendReliable
		if sendReliable == nil {
			sendReliable = ml.SendReliable
		}
		local := ml.LocalNode().Name
		for _, node := range ml.Members() {
			if node.Name == local {
				continue
			}
			if err := sendReliable(node, msgBytes); err != nil {
				c.logger.Debug("Failed to send cluster message to peer",
					"peer", node.Name, "type", uint8(msgType), "bytes", len(msgBytes), "error", err)
			}
		}
	})
	return nil
}

// enqueue puts b on the gossip queue, in place of a queued message of the same
// name. A new event is refused once the queue already holds its priority's
// share of maxQueuedBroadcasts (Priority.queueLimit): counted as queue_full
// under its type, and warned about. The shares keep room for what matters
// more: the auth limiter's username statistics are refused at half the queue,
// its failure counts at three quarters, its blocks and unblocks only when the
// queue is full. Without a bound, a burst of auth events outran the drain, and
// once the peers had stopped answering for a while nothing drained (see
// maxQueuedBroadcasts). What is queued stays until gossip has sent it as often
// as it sends a message.
//
// A replacement takes no room, so it is never refused, and neither is a
// snapshot: its name, its type and scope, gives it one place at most, so
// refusing it would bound nothing and only keep this node's connection counts
// and rate-limit windows from its peers while the queue is full. A snapshot
// takes its place like any message, and the queue holds at most
// maxQueuedBroadcasts messages and one per snapshot type and scope. Blocks and
// unblocks are not let past the cap: a client with many addresses causes as
// many blocks, and unblocks come from the health API's unblock-ip, which asks
// for no password unless health credentials are set, so neither is bounded by
// what an operator does.
//
// memberlist's Prune would bound the queue too, but it sheds the messages sent
// most often and then the SHORTEST: with nothing sent yet it keeps a flood of
// longer username events and drops a new block or unblock the moment it is
// queued.
//
// queueMu is held around every call into the queue, here, in GetBroadcasts
// and where NewCluster queues the anchor, so queued, which Finished updates
// from inside those calls, is only touched under it.
func (c *Cluster) enqueue(b *broadcast, mode sendMode) {
	c.queueMu.Lock()
	_, replaces := c.queued[b.name]
	queued := len(c.queued)
	admit := replaces || mode.snapshot || queued < mode.prio.queueLimit()
	if admit {
		c.broadcasts.QueueBroadcast(b) // Finished of the message b replaces forgets its name
		c.queued[b.name] = b
	}
	c.queueMu.Unlock()
	if admit {
		return
	}

	c.countDrop(b.kind.String(), "queue_full")
	c.warnOutgoingDrops(&c.queueFullDrops, "queue_full", 1,
		"cluster gossip queue full - dropping messages",
		"queued", queued,
		"limit", maxQueuedBroadcasts,
		"hint", "no peer reachable, or more gossip than the cluster carries: auth rate-limit events (server.auth.rate_limit.cluster_sync_enabled) are the usual source; username statistics are refused first, blocks and unblocks last, snapshots never")
}

// queueAnchor keeps the gossip queue from ever being empty. memberlist's queue
// (v0.5.3, the same in v0.7.0) numbers its messages from 1 again whenever it
// is empty, and a message that then gets the transmit count, length and
// number of one still queued overwrites it in the queue's tree: lost, while
// its name still points at it, so replacing that name later deletes whatever
// message holds the key. The queue empties for a moment when its only message
// is replaced - routine once events about one subject replace each other -
// and when gossip takes every queued message. The anchor is longer than any
// packet, so it is never sent (GetBroadcasts offers less room), enqueue does
// not count it, and its name is no message's (see newBroadcast). NewCluster
// queues it once ml is set.
type queueAnchor struct{}

// queueAnchorSize is the length of the anchor's message: more than a UDP
// packet carries.
const queueAnchorSize = 1 << 16

func (queueAnchor) Name() string { return "anchor" }

func (a queueAnchor) Invalidates(other memberlist.Broadcast) bool {
	o, ok := other.(memberlist.NamedBroadcast)
	return ok && o.Name() == a.Name()
}

// Message is asked for once, when the anchor is queued: memberlist keeps the
// length.
func (queueAnchor) Message() []byte { return make([]byte, queueAnchorSize) }

func (queueAnchor) Finished() {}

// warnOutgoingDrops adds n to the messages dropped on their way out for reason
// since the last warning about it (since), and warns at most every
// dropWarnInterval, saying how many that was. The drops are counted by the
// caller.
func (c *Cluster) warnOutgoingDrops(since *atomic.Int64, reason string, n int, msg string, attrs ...any) {
	since.Add(int64(n))
	if !c.dropWarnings.allow(dropKey{kind: reason}, c.clock()) {
		return
	}
	c.logger.Warn(msg, append([]any{"dropped", since.Swap(0)}, attrs...)...)
}

// --- Helper Types ---

// broadcast is one message on the gossip queue. It is a memberlist
// NamedBroadcast, so QueueBroadcast finds the queued message it replaces in a
// map; for a plain Broadcast it walks the whole queue and asks every plain
// message there whether the new one replaces it.
type broadcast struct {
	c    *Cluster // whose queue it is on: Finished frees its room there
	name string
	kind MessageType
	msg  []byte
}

var _ memberlist.NamedBroadcast = (*broadcast)(nil)

// newBroadcast makes msg, of kind for scope, a message for the gossip queue.
// Its name is what a newer message replaces it by: a snapshot's is its type
// and scope, an event's its type, scope and subject, and an event without a
// subject gets a name of its own and is never replaced. The scope is quoted,
// so no two scopes and subjects spell one name.
func (c *Cluster) newBroadcast(kind MessageType, scope, subject string, snapshot bool, msg []byte) *broadcast {
	var name string
	switch {
	case snapshot:
		name = "snapshot " + kind.String() + " " + strconv.Quote(scope)
	case subject != "":
		name = "event " + kind.String() + " " + strconv.Quote(scope) + " " + subject
	default:
		name = "event #" + strconv.FormatUint(c.unnamed.Add(1), 10)
	}
	return &broadcast{c: c, name: name, kind: kind, msg: msg}
}

// Name is what b waits under on the queue (see newBroadcast).
func (b *broadcast) Name() string {
	return b.name
}

// Invalidates reports whether b replaces other: a message of the same name, as
// memberlist requires of a NamedBroadcast (it compares the names itself and
// does not call this for one).
func (b *broadcast) Invalidates(other memberlist.Broadcast) bool {
	o, ok := other.(memberlist.NamedBroadcast)
	return ok && o.Name() == b.name
}

func (b *broadcast) Message() []byte {
	return b.msg
}

// Finished is called when memberlist stops sending b: sent as often as it
// sends a message, or replaced by a newer one of its name. Either way b no
// longer takes room on the queue. memberlist calls it from inside a call into
// the queue, and every such call is made holding queueMu (see enqueue).
func (b *broadcast) Finished() {
	if b.c.queued[b.name] == b {
		delete(b.c.queued, b.name)
	}
}

type logWriter struct {
	logger *slog.Logger
}

func (w *logWriter) Write(p []byte) (n int, err error) {
	// Strip trailing newline from memberlist logs to prevent escaped newlines
	msg := string(p)
	if len(msg) > 0 && msg[len(msg)-1] == '\n' {
		msg = msg[:len(msg)-1]
	}
	w.logger.Debug(msg)
	return len(p), nil
}

// HealthStatus returns cluster health information
func (c *Cluster) HealthStatus() map[string]interface{} {
	members := c.Members()
	alive := 0
	suspect := 0
	dead := 0

	for _, member := range members {
		switch member.State {
		case memberlist.StateAlive:
			alive++
		case memberlist.StateSuspect:
			suspect++
		case memberlist.StateDead:
			dead++
		}
	}

	return map[string]interface{}{
		"node_name":       c.LocalNode().Name,
		"total_members":   len(members),
		"alive_members":   alive,
		"suspect_members": suspect,
		"dead_members":    dead,
		"bind_addr":       net.JoinHostPort(c.ml.LocalNode().Addr.String(), fmt.Sprintf("%d", c.ml.LocalNode().Port)),
	}
}

// WaitForMembers waits until at least minMembers are in the cluster or timeout is reached
func (c *Cluster) WaitForMembers(minMembers int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.NumMembers() >= minMembers {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %d members (current: %d)", minMembers, c.NumMembers())
}
