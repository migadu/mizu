package smtp

import (
	"encoding/json"
	"log/slog"
	"migadu/mizu/pkg/cluster"
	"migadu/mizu/pkg/concurrency"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Bounds applied to untrusted auth-rate-limit gossip. Without them a peer could
// block any IP effectively forever or report an absurd failure count.
const (
	maxAuthGossipFailureCount = 10_000           // Sane ceiling for a failure counter
	maxAuthGossipUsernameLen  = 320              // RFC 5321 max email/localpart-ish bound
	authGossipBlockSkewMargin = 10 * time.Minute // Allowance for clock skew + event age
)

// AuthRateLimitEventType identifies the type of auth rate limit event
type AuthRateLimitEventType string

const (
	AuthRateLimitEventBlockIP         AuthRateLimitEventType = "BLOCK_IP"
	AuthRateLimitEventUnblockIP       AuthRateLimitEventType = "UNBLOCK_IP"
	AuthRateLimitEventFailureCount    AuthRateLimitEventType = "FAILURE_COUNT"
	AuthRateLimitEventBlockSubnet     AuthRateLimitEventType = "BLOCK_SUBNET"
	AuthRateLimitEventUnblockSubnet   AuthRateLimitEventType = "UNBLOCK_SUBNET"
	AuthRateLimitEventUsernameFailure AuthRateLimitEventType = "USERNAME_FAILURE"
	AuthRateLimitEventUsernameSuccess AuthRateLimitEventType = "USERNAME_SUCCESS"
)

// AuthRateLimitEvent represents a rate limit event to broadcast
type AuthRateLimitEvent struct {
	Type      AuthRateLimitEventType
	IP        string
	Timestamp time.Time
	NodeID    string // Originating node

	// For BLOCK_IP events
	BlockedUntil time.Time
	FailureCount int
	FirstFailure time.Time

	// For FAILURE_COUNT events
	LastDelay time.Duration

	// For USERNAME_* events
	Username string

	// For *_SUBNET events
	Subnet string
}

// AuthRateLimitCluster is what the auth rate limiter needs from the cluster.
// Pass a per-server view (cluster.Cluster.Scoped) so that a node running
// several submission servers keeps their blocks apart. subject is what the
// event is about (eventSubject): a newer event with the same subject replaces
// one still waiting to be gossiped. prio is how soon a filling gossip queue
// refuses the event (eventPriority).
type AuthRateLimitCluster interface {
	BroadcastAuthRateLimit(subject string, prio cluster.Priority, data []byte) error
	RegisterAuthRateLimitHandler(handler func(data []byte))
	LocalNodeName() string
}

// ClusterAuthRateLimiter handles cluster synchronization for auth rate limiting
type ClusterAuthRateLimiter struct {
	limiter        *AuthRateLimiter
	cluster        AuthRateLimitCluster
	logger         *slog.Logger
	broadcastQueue []AuthRateLimitEvent
	queueMu        sync.Mutex
	nodeID         string
	maxQueueSize   int
}

// NewClusterAuthRateLimiter creates a new cluster auth rate limiter
func NewClusterAuthRateLimiter(limiter *AuthRateLimiter, clusterMgr AuthRateLimitCluster, logger *slog.Logger) *ClusterAuthRateLimiter {
	nodeID := clusterMgr.LocalNodeName()

	cl := &ClusterAuthRateLimiter{
		limiter:        limiter,
		cluster:        clusterMgr,
		logger:         logger,
		broadcastQueue: make([]AuthRateLimitEvent, 0),
		nodeID:         nodeID,
		maxQueueSize:   10000, // Same as Sora
	}

	// Start broadcast routine
	concurrency.SafeGo(logger, "auth-rate-limiter-cluster-broadcast", cl.broadcastRoutine)

	return cl
}

// BroadcastBlockIP broadcasts an IP block event
func (c *ClusterAuthRateLimiter) BroadcastBlockIP(ip string, blockedUntil time.Time, failureCount int, firstFailure time.Time) {
	event := AuthRateLimitEvent{
		Type:         AuthRateLimitEventBlockIP,
		IP:           ip,
		BlockedUntil: blockedUntil,
		FailureCount: failureCount,
		FirstFailure: firstFailure,
		Timestamp:    time.Now(),
		NodeID:       c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastUnblockIP broadcasts an IP unblock event
func (c *ClusterAuthRateLimiter) BroadcastUnblockIP(ip string) {
	event := AuthRateLimitEvent{
		Type:      AuthRateLimitEventUnblockIP,
		IP:        ip,
		Timestamp: time.Now(),
		NodeID:    c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastFailureCount broadcasts a failure count update
func (c *ClusterAuthRateLimiter) BroadcastFailureCount(ip string, failureCount int, lastDelay time.Duration, firstFailure time.Time) {
	event := AuthRateLimitEvent{
		Type:         AuthRateLimitEventFailureCount,
		IP:           ip,
		FailureCount: failureCount,
		LastDelay:    lastDelay,
		FirstFailure: firstFailure,
		Timestamp:    time.Now(),
		NodeID:       c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastBlockSubnet broadcasts a subnet block event
func (c *ClusterAuthRateLimiter) BroadcastBlockSubnet(subnet string, blockedUntil time.Time, failureCount int, firstFailure time.Time) {
	event := AuthRateLimitEvent{
		Type:         AuthRateLimitEventBlockSubnet,
		Subnet:       subnet,
		BlockedUntil: blockedUntil,
		FailureCount: failureCount,
		FirstFailure: firstFailure,
		Timestamp:    time.Now(),
		NodeID:       c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastUnblockSubnet broadcasts a subnet unblock event
func (c *ClusterAuthRateLimiter) BroadcastUnblockSubnet(subnet string) {
	event := AuthRateLimitEvent{
		Type:      AuthRateLimitEventUnblockSubnet,
		Subnet:    subnet,
		Timestamp: time.Now(),
		NodeID:    c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastUsernameFailure broadcasts a username failure event
func (c *ClusterAuthRateLimiter) BroadcastUsernameFailure(username string, failureCount int, firstFailure time.Time) {
	if !c.peersTakeUsername(username) {
		return
	}
	event := AuthRateLimitEvent{
		Type:         AuthRateLimitEventUsernameFailure,
		Username:     username,
		FailureCount: failureCount,
		FirstFailure: firstFailure,
		Timestamp:    time.Now(),
		NodeID:       c.nodeID,
	}

	c.queueEvent(event)
}

// BroadcastUsernameSuccess broadcasts a username success event
func (c *ClusterAuthRateLimiter) BroadcastUsernameSuccess(username string) {
	if !c.peersTakeUsername(username) {
		return
	}
	event := AuthRateLimitEvent{
		Type:      AuthRateLimitEventUsernameSuccess,
		Username:  username,
		Timestamp: time.Now(),
		NodeID:    c.nodeID,
	}

	c.queueEvent(event)
}

// peersTakeUsername reports whether peers apply an event about username:
// sanitizeEvent drops one longer than maxAuthGossipUsernameLen. AUTH takes far
// longer names (go-smtp reads command lines of up to 2000 bytes, so a SASL
// username can be about 1.5 KB), and such an event was sent only for every
// peer to drop it. Up to about 700 bytes of username it fits the cluster's
// 1024-byte gossip message, so it was gossiped; longer, it went to every
// member over TCP. (Measured for plain ASCII with the cluster's envelope: the
// bound moves with the node and server names, between about 680 and 740 bytes
// for node names of 6 to 28 characters.) Not sent now, and counted as dropped
// (reason username_too_long).
func (c *ClusterAuthRateLimiter) peersTakeUsername(username string) bool {
	if len(username) <= maxAuthGossipUsernameLen {
		return true
	}
	if c.limiter != nil && c.limiter.metrics != nil && c.limiter.metrics.ClusterGossipDropped != nil {
		c.limiter.metrics.ClusterGossipDropped.WithLabelValues(
			cluster.MessageTypeAuthRateLimit.String(), "username_too_long").Inc()
	}
	c.logger.Debug("auth rate limit event not gossiped: username longer than peers accept",
		"bytes", len(username), "limit", maxAuthGossipUsernameLen)
	return false
}

// queueEvent adds an event to the broadcast queue
func (c *ClusterAuthRateLimiter) queueEvent(event AuthRateLimitEvent) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()

	// Check queue size limit
	if len(c.broadcastQueue) >= c.maxQueueSize {
		// Drop oldest 10% (1000 events)
		dropCount := c.maxQueueSize / 10
		c.broadcastQueue = c.broadcastQueue[dropCount:]
		c.logger.Warn("auth rate limit broadcast queue overflow, dropped oldest events",
			"dropped", dropCount,
			"remaining", len(c.broadcastQueue))
	}

	c.broadcastQueue = append(c.broadcastQueue, event)
}

// HandleClusterEvent handles incoming cluster events
func (c *ClusterAuthRateLimiter) HandleClusterEvent(data []byte) {
	var event AuthRateLimitEvent
	if err := decodeEvent(data, &event); err != nil {
		c.logger.Warn("failed to decode auth rate limit event", "error", err)
		return
	}

	// Ignore our own events
	if event.NodeID == c.nodeID {
		return
	}

	// Ignore stale events (older than 5 minutes)
	if time.Since(event.Timestamp) > 5*time.Minute {
		c.logger.Debug("ignoring stale auth rate limit event",
			"type", event.Type,
			"age", time.Since(event.Timestamp))
		return
	}

	// Gossip is untrusted: validate/clamp fields before applying so a malicious
	// or buggy peer cannot lock out an arbitrary IP forever or inject an absurd
	// failure counter. Events referencing an unparseable IP or username are dropped.
	if !c.sanitizeEvent(&event) {
		return
	}

	// Handle event based on type
	switch event.Type {
	case AuthRateLimitEventBlockIP:
		c.limiter.ApplyBlockIP(event.IP, event.BlockedUntil, event.FailureCount, event.FirstFailure)

	case AuthRateLimitEventUnblockIP:
		c.limiter.ApplyUnblockIP(event.IP)

	case AuthRateLimitEventFailureCount:
		c.limiter.ApplyFailureCount(event.IP, event.FailureCount, event.LastDelay, event.FirstFailure)

	case AuthRateLimitEventBlockSubnet:
		c.limiter.ApplyBlockSubnet(event.Subnet, event.BlockedUntil, event.FailureCount, event.FirstFailure)

	case AuthRateLimitEventUnblockSubnet:
		c.limiter.ApplyUnblockSubnet(event.Subnet)

	case AuthRateLimitEventUsernameFailure:
		c.limiter.ApplyUsernameFailure(event.Username, event.FailureCount, event.FirstFailure)

	case AuthRateLimitEventUsernameSuccess:
		c.limiter.ClearUsernameFailure(event.Username)

	default:
		c.logger.Warn("unknown auth rate limit event type", "type", event.Type)
	}
}

// sanitizeEvent validates and clamps an incoming gossip event in place. It
// returns false if the event should be dropped entirely.
func (c *ClusterAuthRateLimiter) sanitizeEvent(event *AuthRateLimitEvent) bool {
	switch event.Type {
	case AuthRateLimitEventBlockIP, AuthRateLimitEventUnblockIP, AuthRateLimitEventFailureCount:
		if net.ParseIP(event.IP) == nil {
			c.logger.Warn("dropping auth rate limit event with invalid IP", "type", event.Type, "ip", event.IP)
			return false
		}
	case AuthRateLimitEventBlockSubnet, AuthRateLimitEventUnblockSubnet:
		if !validGossipSubnet(event.Subnet) {
			c.logger.Warn("dropping auth rate limit event with invalid subnet", "type", event.Type, "subnet", event.Subnet)
			return false
		}
	case AuthRateLimitEventUsernameFailure, AuthRateLimitEventUsernameSuccess:
		if event.Username == "" || len(event.Username) > maxAuthGossipUsernameLen {
			c.logger.Warn("dropping auth rate limit event with invalid username", "type", event.Type)
			return false
		}
	}

	// Clamp failure counts to a sane ceiling (also guards against negatives).
	if event.FailureCount < 0 {
		event.FailureCount = 0
	} else if event.FailureCount > maxAuthGossipFailureCount {
		event.FailureCount = maxAuthGossipFailureCount
	}

	// Clamp the block expiry: a peer must not be able to block an IP for longer
	// than this node's own maximum block duration (plus a skew/age margin).
	if !event.BlockedUntil.IsZero() {
		maxUntil := time.Now().Add(c.limiter.MaxBlockDuration() + authGossipBlockSkewMargin)
		if event.BlockedUntil.After(maxUntil) {
			event.BlockedUntil = maxUntil
		}
	}

	return true
}

// validGossipSubnet bounds the blast radius a peer can claim: the prefix must
// parse, be in canonical (masked) form, and be no broader than a /16 (v4) or
// /32 (v6) — gossip must never be able to block half the internet — and no
// narrower than a single member identity, where per-IP events are the honest
// vocabulary. Deliberately NOT an equality check against this node's own
// configured prefix length: nodes may briefly disagree during a config
// rollout, and a /23 from a peer is still a legitimate, bounded block.
func validGossipSubnet(subnet string) bool {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return false
	}
	if prefix.Masked() != prefix {
		return false
	}
	bits := prefix.Bits()
	if prefix.Addr().Is4() {
		return bits >= 16 && bits < 32
	}
	return bits >= 32 && bits <= ipv6MemberBits
}

// broadcastRoutine periodically broadcasts queued events
func (c *ClusterAuthRateLimiter) broadcastRoutine() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		c.queueMu.Lock()
		if len(c.broadcastQueue) == 0 {
			c.queueMu.Unlock()
			continue
		}

		// Get events to broadcast
		events := make([]AuthRateLimitEvent, len(c.broadcastQueue))
		copy(events, c.broadcastQueue)
		c.broadcastQueue = c.broadcastQueue[:0]
		c.queueMu.Unlock()

		for _, event := range events {
			c.broadcast(event)
		}
	}
}

// broadcast hands one event to the cluster, under its subject and priority.
func (c *ClusterAuthRateLimiter) broadcast(event AuthRateLimitEvent) {
	data, err := encodeEvent(event)
	if err != nil {
		c.logger.Warn("failed to encode auth rate limit event", "error", err)
		return
	}
	if err := c.cluster.BroadcastAuthRateLimit(eventSubject(event), eventPriority(event), data); err != nil {
		c.logger.Warn("failed to broadcast auth rate limit event", "error", err)
	}
}

// eventSubject is what an event is about, for the cluster's gossip queue: a
// newer event with the same subject replaces one still waiting there, so a
// burst about one address, subnet or account takes one place in the queue.
//
// The subject is the event's type and what it is about, so an event only ever
// replaces one of its own type, and for each type the newer event leaves the
// receiver where the sender is now:
//
//   - BLOCK_IP, BLOCK_SUBNET: the newer block ends no earlier, and the
//     receiver keeps the later end (ApplyBlockIP, ApplyBlockSubnet), as it
//     would with both.
//   - FAILURE_COUNT, USERNAME_FAILURE: the newer carries the sender's count
//     as it is now. Within one window that count only grows, and the
//     receiver, which keeps the higher count, ends where both would have
//     left it. After the sender forgave failures to a successful login or
//     started a new window, the receiver holds the sender's current, lower
//     count instead of the older, higher one it would have kept with both
//     (ApplyFailureCount and ApplyUsernameFailure only ever raise a count).
//   - UNBLOCK_IP, UNBLOCK_SUBNET, USERNAME_SUCCESS carry nothing but what
//     they are about. Merged USERNAME_SUCCESS events reach the receiver
//     once, so its success count for the user (which nothing reads) counts
//     them once.
//
// Events of different types are never merged: a FAILURE_COUNT carries no
// block, a BLOCK_IP no delay, and an UNBLOCK_IP lifts what a BLOCK_IP set.
// With one subject per address, a FAILURE_COUNT queued after a BLOCK_IP
// (a session that passed the check before the block, after a successful login
// forgave some of the address's failures) would have replaced the block, and
// peers would never have applied it. Across types the queue keeps no order:
// memberlist sends the least-sent first, then the longest. A type this build
// does not know has no subject and is never replaced.
func eventSubject(e AuthRateLimitEvent) string {
	switch e.Type {
	case AuthRateLimitEventBlockIP, AuthRateLimitEventUnblockIP, AuthRateLimitEventFailureCount:
		return string(e.Type) + " " + e.IP
	case AuthRateLimitEventBlockSubnet, AuthRateLimitEventUnblockSubnet:
		return string(e.Type) + " " + e.Subnet
	case AuthRateLimitEventUsernameFailure, AuthRateLimitEventUsernameSuccess:
		return string(e.Type) + " " + e.Username
	default:
		return ""
	}
}

// eventPriority is how soon the cluster's gossip queue, as it fills, refuses
// an event (cluster.Priority). Blocks and unblocks change what peers enforce
// and come once per address or subnet blocked or lifted: refused only when
// the queue is full. A FAILURE_COUNT sets an address's delay at peers and
// comes with every failed AUTH that does not block: refused at three
// quarters. USERNAME_FAILURE and USERNAME_SUCCESS only feed peers' statistics
// (no peer enforces anything on a username's count) and come with every
// AUTH, failed or successful: refused at half, so a flood of them leaves room
// for everything else. A type this build does not know is normal.
func eventPriority(e AuthRateLimitEvent) cluster.Priority {
	switch e.Type {
	case AuthRateLimitEventBlockIP, AuthRateLimitEventUnblockIP,
		AuthRateLimitEventBlockSubnet, AuthRateLimitEventUnblockSubnet:
		return cluster.PriorityHigh
	case AuthRateLimitEventUsernameFailure, AuthRateLimitEventUsernameSuccess:
		return cluster.PriorityLow
	default:
		return cluster.PriorityNormal
	}
}

// encodeEvent encodes an event as JSON. The gossip envelope
// (cluster.GossipMessage) carries its payload as json.RawMessage, so the
// payload must itself be JSON: the previous gob encoding made every envelope
// fail to marshal and no auth rate-limit event was ever broadcast.
func encodeEvent(event AuthRateLimitEvent) ([]byte, error) {
	return json.Marshal(event)
}

// decodeEvent decodes an event produced by encodeEvent.
func decodeEvent(data []byte, event *AuthRateLimitEvent) error {
	return json.Unmarshal(data, event)
}
