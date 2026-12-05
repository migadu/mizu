# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Mizu is a high-performance, distributed SMTP relay server written in Go that accepts emails via SMTP and synchronously forwards them to a configured HTTP backend. It's designed for production use with comprehensive security, anti-spam features, and distributed coordination.

**Core Principle**: Zero message loss - SMTP `250 OK` is sent ONLY after receiving HTTP `200`/`202` from the backend. No internal message queue; delivery is synchronous.

## Build & Run Commands

```bash
# Build both binaries
make build                    # Builds mizu-server and mizu-admin
make mizu-server             # Build only the server
make mizu-admin              # Build only the admin CLI

# Run tests
make test                    # Run all tests
go test -race ./...          # Run with race detector
go test ./pkg/smtp -run E2E -v  # Run SMTP integration tests

# Generate documentation
make docs                    # Generate package documentation in docs/generated/
make godoc                   # Start godoc server at http://localhost:6060

# Generate example config
./mizu-server generate-config > config.toml.example

# Run server
./mizu-server --config config.toml     # Production mode
./mizu-server --local                  # Local dev mode (no TLS, dumps to terminal)

# Admin CLI operations
./mizu-admin health                    # Check server health
./mizu-admin stats                     # View statistics
./mizu-admin blocked-ips               # List blocked IPs
./mizu-admin flush-cache               # Flush caches
```

## API Documentation

The codebase is fully documented using Go documentation (godoc). View the complete API documentation:

```bash
# Generate documentation files
make docs

# Or start an interactive documentation server
make godoc
# Then visit: http://localhost:6060/pkg/migadu/mizu/
```

Key packages:
- **[pkg/validation](pkg/validation/)**: Email authentication (SPF, DKIM, DMARC, ARC)
- **[pkg/smtp](pkg/smtp/)**: SMTP protocol implementation
- **[pkg/config](pkg/config/)**: Configuration management
- **[pkg/poster](pkg/poster/)**: HTTP delivery and circuit breaker
- **[pkg/cluster](pkg/cluster/)**: Distributed coordination
- **[pkg/stats](pkg/stats/)**: Reputation tracking

## Architecture & Key Concepts

### Multi-Binary Structure

- **`cmd/mizu-server`**: Main SMTP relay server
- **`cmd/mizu-admin`**: CLI tool for operational tasks (health checks, stats viewing)

### Core Components

1. **SMTP Server** ([pkg/smtp/](pkg/smtp/))
   - `Backend`: Main server implementation, creates sessions
   - `Session`: Per-connection handler with complete email validation pipeline
   - Entry point: `Backend.NewSession()` → creates `Session` for each connection
   - Message flow: Connection → rDNS → DNSBL → SPF/DKIM/DMARC/ARC → Header validation → HTTP POST to backend
   - **Debug logging**: Enable per-server with `debug = true` in `[server]` section to see all SMTP protocol commands and responses

2. **Distributed Coordination** ([pkg/cluster/](pkg/cluster/))
   - Uses **hashicorp/memberlist** for P2P gossip protocol
   - Supports leader election for TLS certificate management
   - **Leadership needs a majority once the cluster has been seen** (`canLead`).
     Confirmation used to be a one-way latch, so a node that had seen the cluster
     went on electing itself after losing sight of it — a partition gave both
     sides a leader, and both order certificates. A node that has seen a peer now
     needs `quorum()` visible members; below that it stands down and `GetLeader()`
     is `""`. The minority keeps serving what it holds — only issuing and renewing
     stop, and those have weeks of slack.
   - **A node elects nobody until its membership is confirmed**
     (`membershipConfirmed`, [pkg/cluster/memberlist.go](pkg/cluster/memberlist.go)).
     The leader is the smallest node name, and a node that has not reached its
     peers is the only name it knows — it would elect itself. With peers
     configured, `IsLeader()` is false and `GetLeader()` is `""` until another
     member is seen, or until `LeaderGracePeriod` (1 min) passes with no peer
     reachable, so a genuinely lone node can still renew certificates.
   - **memberlist never retries a join.** `rejoinLoop` retries every 15s while
     any configured peer is missing (`NumMembers() < len(peers)+1`). Without it,
     nodes restarted at the same moment (an ansible deploy) each miss the
     other's listener and stay one-member clusters — each one leader — until
     the next restart. Retrying only while *alone* was not enough: memberlist
     drops a dead node after 30s and never reconnects it on its own, so a
     partition that left no side alone (two and two) never healed, and with a
     majority required to lead, the whole cluster stayed leaderless.
   - **The majority is counted one node per distinct `peers` entry**
     (`clusterSize`): entries normalised (lower case, explicit port, canonical
     IP) and deduplicated, less entries whose every address is this node's
     (memberlist tolerates joining yourself; the manual `cluster.peers` override
     is passed through verbatim). DNS is used only for that self check. Cleverer
     rules each broke a real configuration: counting resolved addresses made a
     dual-stack peer two nodes; flooring at the most members ever seen kept a
     decommissioned node in the count until every survivor restarted. **Write
     `peers` as every other node once, by address** — the ansible template does.
     One DNS name for the whole cluster counts as one peer and undercounts the
     majority, so a partition could give both sides a leader: unsupported.
     Join still gets the list as written.
   - `rejoinLoop` does not log a successful join — memberlist calls one
     successful as soon as any live peer answers, so with a node down every
     retry "succeeds"; `NotifyJoin` logs members that really come back. It warns
     once a member has been missing past `LeaderGracePeriod`, then every 10 min,
     so a peer with the wrong port or gossip key is not silent.
   - Shares connection state and rate limits across cluster nodes
   - Message types: `MessageTypeConnectionState`, `MessageTypeRateLimit`,
     `MessageTypeAuthRateLimit`
   - **Gossip and push/pull state are per `[[server]]` name**
     (`Cluster.Scoped`): a message or state entry reaches only the server of
     the same name on the receiving node, so every node must use the same
     names for the same roles (the ansible template does). Anything for a name
     this node does not handle, or a feature its server of that name has off,
     is dropped, counted (`mizu_cluster_gossip_dropped_total{type,reason}`,
     reason `unknown_scope`) and logged the first time, then at most once
     every 10 min per type and scope while drops continue:
     `cluster gossip for a server scope this node does not handle - dropped`
     (push/pull state:
     `cluster state for a server scope this node does not handle - dropped`),
     with the scopes this node handles and a hint (gossip also names the type
     and the sender). Tests: `TestAudit_GossipForAnUnknownScopeIsLogged`,
     `TestAudit_StateForAnUnknownScopeIsLogged`.
   - **Not before the servers are registered**: `NewCluster` joins the peers,
     and the join's push/pull merges their state, before main.go has created
     any server, so every start drops state and gossip for names that do
     match. main.go calls `ServersRegistered()` after the server loop; until
     then a drop is logged at Debug only and does not use up the warning. It
     is counted as reason `starting` once `SetMetrics` has attached the
     metrics; the join's own push/pull comes before that and is not counted.
     A process that never calls `ServersRegistered()` is caught by the first
     drop 5 min after `NewCluster` (`serversRegisteredDeadline`, far beyond any
     start): it warns once,
     `cluster: ServersRegistered was never called - treating this node's servers as registered`,
     and the servers count as registered from then on. Tests:
     `TestAudit_DropsWhileServersRegisterAreNotWarnedAbout`,
     `TestAudit_UnknownScopeIsWarnedAboutOnceServersAreRegistered`,
     `TestAudit_StartEndsAtTheDeadlineWithoutServersRegistered`.
   - **Snapshots are ordered per sender**: the envelope names the sender
     (`node`) and numbers snapshots (`seq`, wall-clock ns, strictly
     increasing); a receiver drops one not newer than the last it handled from
     that node, type and scope, so a small snapshot delayed on UDP cannot
     overwrite a newer large one sent over TCP. Events carry no `seq` and are
     not ordered. A drop of an older snapshot is counted as reason `stale`;
     a repeat of the last one (memberlist retransmits routinely) is not. The
     stream's lock is held while its handler runs, the map lock never is.
     Numbers keep rising across a restart unless, after a restart the peers'
     failure detection did not notice (a crash and a quick restart), the wall
     clock reads earlier than the last number sent before it (stepped back,
     before or across the restart, and not caught up): the peers then drop
     its snapshots (`stale`, Debug) until its clock passes their last number
     or they forget the node.
     Tests: `TestAudit_OlderSnapshotArrivingLateIsDropped`,
     `TestAudit_SnapshotsAreOrderedAndEventsAreNot`,
     `TestAudit_NewerSnapshotWaitsWhileAnOlderOneIsHandled`,
     `TestAudit_StaleSnapshotsAreCounted`.
   - **The gossip queue merges and is bounded** (`send`, `enqueue`,
     `newBroadcast`). A message leaves memberlist's queue only after
     `RetransmitMult` x ceil(log10(members+1)) sends (3 up to nine nodes): a
     two-node cluster drains about 8 auth events a second. A node whose
     peers stop answering goes on sending them queued messages, lost and
     uncounted: memberlist gossips to members it holds alive or suspect, and
     to dead ones for `GossipToTheDeadTime` (30 s) after declaring them
     dead, and its pings to members it holds alive carry messages too. After
     that the queue stops draining. Every queued message is a memberlist
     `NamedBroadcast` - a snapshot named by type and scope, an event by type,
     scope and the subject its sender gives (`BroadcastAuthRateLimit(subject,
     prio, data)`; the auth limiter's are `eventSubject` and
     `eventPriority`) - and a newer one replaces the queued one of its name
     through memberlist's map. Plain broadcasts made every `QueueBroadcast`
     walk the whole queue, under the mutex that gossip and every ping's
     piggyback wait on. The queue is capped at `maxQueuedBroadcasts` (1024)
     and **refuses lower priorities first**: a new event is refused once the
     queue holds its `Priority`'s share - `PriorityLow` (username
     statistics; also the zero value and any value this build does not know)
     half, `PriorityNormal` (FAILURE_COUNT) three quarters, `PriorityHigh`
     (blocks, unblocks) all of it. A replacement takes no room and is never
     refused; what is queued stays until sent. **A snapshot is never
     refused**: its name gives it one place per type and scope, so refusing
     it bounds nothing and only keeps the node's connection counts and
     rate-limit windows from its peers. It counts like any message, so the
     queue holds at most 1024 messages and one per snapshot type and scope.
     Blocks and unblocks stay under the cap: a client with many addresses
     causes as many blocks, and `/api/unblock-ip` asks for no password unless
     health credentials are set. Do not bound the queue with memberlist's
     `Prune`: that sheds the most-sent and then the **shortest** messages,
     so with nothing sent yet a flood of longer username events pushes a
     new block or unblock out the moment it is queued. A refusal is counted
     as `queue_full` under the message's type and warned about at most
     every 10 min: `cluster gossip queue full - dropping messages`. Priority
     does not change the send order (memberlist's: least sent, then longest).
     A message too large for a packet goes to every member over TCP; for
     events at most `maxReliableEventSends` (32) at a time, past that one is
     dropped, counted as `send_busy`: `cluster gossip: too many large
     messages being sent - dropping`. **queueMu is held around every call
     into the queue** (`enqueue`, `GetBroadcasts`, the anchor in
     `NewCluster`): `broadcast.Finished` keeps `c.queued`, the messages
     `enqueue` counts, in step with memberlist's queue. **`EventDelegate`
     methods run under memberlist's node lock held for writing**: they must
     not read the member list or broadcast (`send` reads `LocalNode`).
   - **memberlist's queue loses a message when it empties** (v0.5.3, the
     same in v0.7.0): it numbers messages from 1 again, and a message that
     then gets the transmit count, length and number of one still queued
     overwrites it in its tree (its name still points at it). Replacing the
     only queued message empties the queue for a moment, as does gossip
     taking every message. `queueAnchor` - longer than any packet, so never
     sent (`GetBroadcasts` offers less room), and not counted by `enqueue` -
     keeps the queue from ever being empty. Keep it until memberlist keeps
     numbering. **`NewCluster` queues it only after setting `ml`**:
     memberlist answers pings from inside `Create`, each answer calls
     `GetBroadcasts`, and memberlist calls `NumNodes` (which reads `ml`
     unlocked) only while something is queued, so an anchor queued before
     `Create` raced with that assignment.
     Tests: `TestAudit_EventsAboutOneSubjectTakeOneQueueEntry`,
     `TestAudit_QueuedEventsAreNotLostToReusedNumbers`,
     `TestAudit_GossipQueueIsCappedAndRefusalsAreCounted`,
     `TestAudit_GossipQueueRefusesLowerPrioritiesFirst`,
     `TestAudit_UnsetOrUnknownPriorityIsLow`,
     `TestAudit_SnapshotsAreQueuedWhenTheQueueIsFull`,
     `TestAudit_QueuedMessagesAreNamed`, `TestAudit_LargeEventSendsAreBounded`,
     `TestAudit_PingsWhileANodeStartsDoNotRace` (fails only under `-race`),
     `TestAudit_GossipAndSendersTakeTurnsOnTheQueue` (meant for `-race`;
     without it, it fails only by chance),
     `TestAudit_SnapshotsOfDifferentScopesDoNotInvalidateEachOther`.

3. **SMTP Authentication** ([pkg/smtp/auth.go](pkg/smtp/auth.go))
   - `HTTPAuthenticator`: HTTP-based authentication for submission servers (ports 587/465)
   - Supports AUTH PLAIN and AUTH LOGIN mechanisms (LOGIN via custom implementation)
   - Requires TLS before authentication (except in local mode)
   - 5-minute authentication cache to reduce API calls
   - Validates that authenticated users can only send from authorized addresses
   - Adds `X-Auth-User` header to delivery for authenticated messages
   - `AuthRateLimiter` ([pkg/smtp/auth_rate_limiter.go](pkg/smtp/auth_rate_limiter.go)) blocks brute force in three tiers, configured under `[server.auth.rate_limit]`:
     - Tier 1 (IP+username), Tier 2 (IP-only), Tier 3 (subnet, [pkg/smtp/auth_subnet.go](pkg/smtp/auth_subnet.go))
     - Tier 3 catches attackers rotating through sibling IPs, which never accumulate under tiers 1-2. It triggers on **breadth** (distinct failing addresses in a subnet: `subnet_max_distinct_ips`, default 8), not volume, so a shared NAT does not qualify. IPv4 groups by /24, IPv6 counts distinct /64s inside a /48
     - A successful login forgives only that username's own failures from
       that IP (`forgiveIPFailures`), never the whole per-IP count: otherwise
       one valid account launders unlimited guesses at other accounts
     - Every tier keys IPv6 by /64 (`bucketIP`), otherwise one allocation supplies 2^64 free identities
     - Refusals are 454 (temporary), an address that logged in successfully within `success_exempt_duration` (default 24h) bypasses subnet blocks, and private/loopback/`subnet_exempt` ranges are never blocked
     - Lift a subnet block with `./mizu-admin unblock-ip 203.0.113.0/24` (CIDR form); blocks and unblocks propagate over cluster gossip
     - Cluster sync (`cluster_sync_enabled`) is **off unless set**: no
       default is applied (the generated example sets it, the ansible
       template defaults it to false), and it needs `cluster.enabled`. Each
       failed AUTH gossips about two events (FAILURE_COUNT or BLOCK_IP, and
       USERNAME_FAILURE), each successful one a USERNAME_SUCCESS. A queued
       event is replaced only by a newer one with the same `eventSubject` -
       its **type** and its IP, subnet or username: a FAILURE_COUNT carries
       no block and a BLOCK_IP no delay, so one subject per address would
       lose one or the other at the peers. A peer keeps the later of two
       blocks and the higher of two counts (the `Apply*` methods), so the
       newest event alone leaves it where both would, unless the sender's
       count went down in between. A filling gossip queue refuses events by
       `eventPriority`: USERNAME_* (statistics only at peers) at half,
       FAILURE_COUNT (and a type it does not know) at three quarters,
       blocks and unblocks only when it is full. An event about a username
       longer than peers accept (`maxAuthGossipUsernameLen`, 320 bytes;
       go-smtp takes about 1.5 KB in AUTH) is not sent, counted as
       `username_too_long`. Peers ignore an event sent more than five
       minutes ago. Tests:
       `TestAudit_AuthEventSubjectIsItsTypeAndWhatItIsAbout`,
       `TestAudit_PeerKeepsTheBlockWhenEventsAreMerged`,
       `TestAudit_PeerKeepsTheLaterBlockAndTheHigherCount`,
       `TestAudit_BlocksAndUnblocksGetThroughAFloodOfOtherEvents`,
       `TestAudit_EventPriorityFollowsWhatPeersDoWithTheEvent`,
       `TestAudit_UsernameLongerThanPeersAcceptIsNotGossiped`,
       `TestAudit_PeersIgnoreAuthEventsOlderThanFiveMinutes`, and in
       pkg/config `TestAudit_ClusterSyncIsOffUnlessSet`

4. **Connection Tracking & DoS Protection** ([pkg/smtp/](pkg/smtp/))
   - `AcceptLimiter` ([pkg/smtp/accept_limiter.go](pkg/smtp/accept_limiter.go)):
     listener wrapper that applies `max_connections` / `max_connections_per_ip`
     to open sockets at accept, before EHLO. Everything below only starts at
     EHLO (go-smtp calls `NewSession` from the greeting), so without it a peer
     that never greets is uncounted. Sits under PROXY protocol and TLS; trusted
     proxies are exempt from the per-IP count. A slot is given back only when
     its socket closes (no reaper), so **counting is not bounding**: a socket
     on which no session has opened is closed after `PreSessionTimeout` (10
     min, no reply: the limiter is below TLS); after that the session deadline
     (below) ends it, unless the client keeps delivering messages (each
     restarts it, by design) or keeps starting message bodies that are refused
     or fail (open, below). `NewSession` ends the pre-session bound through
     `openSessionOn`, which finds the limiter's conn under `c.Conn()` through
     `*tls.Conn.NetConn()` and `*proxyproto.Conn.Raw()` (go-smtp v1.0.3 has no
     per-connection hook before the first greeting). **`openSessionOn` comes
     after every refusal in `NewSession`** (rate limit, connection limit, rDNS,
     reputation: each one a client can bring about), so a refused greeting
     leaves the bound running, and before anything that uses the socket, so a
     bound that fired while those checks waited on DNS opens no session (421,
     logged at Info). Without a session go-smtp answers NOOP, VRFY and RSET
     itself, a refused greeting opens none, and every command re-arms
     `timeout_seconds`, so without the bound one host could hold every slot
     forever. Tests:
     `TestAudit_RefusedGreetingLeavesThePreSessionBoundRunning`,
     `TestAudit_PreSessionBoundFiringDuringTheGreetingOpensNoSession`
   - **Session timeouts: go-smtp v1.0.3 owns the read deadline**
     ([pkg/smtp/server.go](pkg/smtp/server.go), "Session timeouts"). It re-arms
     it before every read of the client's input, overwriting anything a session
     callback set, so every bound on a session is handed to go-smtp:
     `smtp.ApplyTimeouts` per server (`newSMTPServer` in
     [cmd/mizu-server/main.go](cmd/mizu-server/main.go)),
     `Conn.SetSessionDeadline` per connection; before a session opens, the
     bound is the `AcceptLimiter`'s. **One exception: the wait for a BDAT
     transfer's first chunk is bounded by `readMessageData`'s socket deadline,
     not by go-smtp's arming** (below). Each wait for a command (also before
     the greeting and for a TLS handshake): `timeout_seconds` (`ReadTimeout`).
     Each wait inside a body, DATA or BDAT: `DataBlockTimeout`, 3 min
     (`DataReadTimeout`), however short `timeout_seconds` is. A whole DATA body
     from the 354, and each BDAT chunk: `DataPhaseBudget`, 10 min
     (`DataTimeout`). The session: `SessionDeadline`, 30 min, restarted by each
     delivered message, and moved to at least `DataPhaseBudget` ahead by each
     DATA and the first chunk of each BDAT transfer, **delivered or not**
     (`Data` calls `ensureSessionBudget` before it reads the body); go-smtp
     checks it on every read and before every command, including NOOP and VRFY,
     which it answers itself, and RSET, whose `Session.Reset` cannot refuse,
     and it bounds a BDAT transfer as a whole. So it ends a client whose
     commands start no message body (NOOP, VRFY, RSET, MAIL, RCPT), not one
     that starts bodies which are refused or fail, one more often than every
     `DataPhaseBudget`: only the MAIL/RCPT rate limits and
     `max_connections_per_ip` bound that one (open, A8 in
     docs/security-audit-todo.md; candidate fix: no second reservation without
     a delivery in between; pinned by
     `TestAudit_UndeliveredMessagesStillReserveTheDataBudget`). A socket
     without a session: `PreSessionTimeout`. **Every change to
     `Session.sessionDeadline` goes through `setSessionDeadlineLocked`**, which
     mirrors it into go-smtp: `NewSession` (`startSessionDeadline`),
     `extendSessionDeadline` after a delivery, `ensureSessionBudget` when
     `Data` starts. For BDAT, go-smtp runs `Data` on its own goroutine and may
     already be waiting for the first chunk with the old deadline, a wait it
     does not re-arm until bytes arrive: **`readMessageData` must set the
     socket's read deadline, to `DataBlockTimeout`** (`setCommandTimeout`'s
     `SetDeadline`). That carries the reservation to the wait
     (`TestAudit_DataGetsItsBudgetNearTheSessionDeadline/BDAT`), and its value
     alone bounds the wait, which neither `DataPhaseBudget` nor the session
     deadline reaches
     (`TestAudit_StallBeforeTheFirstBDATChunkIsCutAtTheDataBlockTimeout`). The
     reservation reaches a wait armed from the old deadline only if that
     `SetDeadline` lands after go-smtp's (go-smtp reads the session deadline
     under its lock and sets the socket's after unlocking) and before the old
     deadline passes: two windows in go-smtp's arming, which only touch a BDAT
     transfer started near the session deadline and give it a temporary 421. A
     repeated greeting moves nothing; STARTTLS keeps go-smtp's deadline until
     the greeting after it opens a session with its own (once per connection).
     A DATA body that cannot be read to its end gets a 421 from
     `readMessageData`, which go-smtp writes before it closes the connection
     itself; a BDAT chunk that cannot be read gets go-smtp's own 421
     (`handleBdat`), and go-smtp closes the connection after it too. Either
     way **never close the socket in a session callback**: the reply would be
     lost. `Data` sees that chunk's failure as `ErrDataReset` from its reader,
     or, when go-smtp closed the connection before `readMessageData` set its
     deadline (usually, for a client hanging up right after BDAT, though it
     depends on goroutine scheduling), as a closed socket at
     `setCommandTimeout`. Tests:
     `pkg/smtp/session_timeouts_test.go`; the wiring:
     `TestNewSMTPServerHandsGoSMTPTheTimeouts` (cmd/mizu-server)
   - Every per-IP limit here counts the exact peer address (`canonicalIP`; a
     4-in-6 address counts as its IPv4 address): accept limiter, both
     trackers, and the rate limiter's IP key. **Not the /64**, unlike the auth
     tiers: large senders run many hosts inside one /64 (Gmail's outbound
     hosts do), and per /64 they shared one `max_connections_per_ip` and one
     IP rate budget, so their mail was deferred. A host rotating through its
     /64 gets a budget per address; only `max_connections` (tracker and accept
     limiter totals) bounds how many connections it holds.
     Tests: `TestAudit_*CountsEachIPv6Address`. During a rolling upgrade from
     a build that keyed by /64, IPv6 counts gossiped by old and new nodes do
     not combine (different keys) until every node runs the new build
   - `ConnectionTracker`: Local per-IP and global connection limits. Slots are
     `ConnLease`s held by the session: the reaper may take a slot, after which
     the session's own release is a no-op (never release by address when a
     lease is at hand)
   - **One session, one lease per connection; a repeated HELO/EHLO keeps it.**
     go-smtp v1.0.3 calls `NewSession` for a repeated greeting with the old
     session still installed (`Conn.Session()`): returning it keeps it (go-smtp
     calls `Reset`, not `Logout`), a different session replaces it only on
     success (go-smtp then logs the old one out), and a refusal leaves it
     installed with its transaction. `NewSession` returns its own `*Session`
     (`greetAgain`): no second lease, no rate-limit charge, no DNSBL / rDNS /
     reputation, and neither the lease's age (`max_connection_duration`) nor
     `sessionDeadline` restarts; only the shutdown check applies, and the new
     name is checked at MAIL FROM like a first one (before AUTH: after AUTH
     go-smtp keeps the session without calling `NewSession`, and a name an
     earlier MAIL FROM recorded stays). **`NewSession` must never
     log out `c.Session()`**: the old fork did that itself before calling
     `NewSession`, and the leftover eager logout made a refused greeting leave
     a logged-out session in place (lease, `ActiveSessionsWg` slot and active
     count given back, MAIL still 250). STARTTLS is the one handover: go-smtp
     logs the session out and the EHLO after it opens a new session, with a
     new lease and every connect-stage check again. Tests:
     `pkg/smtp/repeated_greeting_test.go`
   - `DistributedTracker`: Cluster-wide connection tracking via gossip + S3 sync
   - `RateLimiter`: Multi-dimensional rate limiting (IP, FROM, FROM_DOMAIN, TO, TO_DOMAIN, AUTHENTICATED_USER) with optional gossip

5. **Reputation & Stats** ([pkg/stats/](pkg/stats/))
   - `Manager`: Tracks IP and domain reputation scores
   - Event-driven architecture with async processing (ring buffer, worker goroutines)
   - Syncs reputation data across cluster via S3
   - LRU-based eviction for memory efficiency (configurable max entries)

6. **Synchronous Delivery with Circuit Breaker** ([pkg/poster/](pkg/poster/))
   - **Retry logic**: Exponential backoff (1s, 2s, 4s...) with configurable max attempts
   - **Circuit breaker**: Protects backend WITHOUT blocking retries
     - Circuit breaker wraps **each individual retry attempt**, not the entire retry loop
     - States: Closed → Open → HalfOpen
     - When open: Returns `ErrCircuitOpen` (marked as retryable), so retries continue
   - **Zero message loss**: SMTP `250 OK` only after successful HTTP delivery
   - **Sender MTA retries**: If all attempts fail, sender's MTA retries for 24-48 hours (RFC 5321)

7. **TLS Certificate Management** ([pkg/tls/](pkg/tls/))
   - `Manager`: Handles autocert with Let's Encrypt (TLS-ALPN-01 and HTTP-01 challenges)
   - Distributed mode: Only cluster leader obtains certificates, stores in S3
   - Uses S3 for certificate storage across instances
   - Alternative: certmagic library for on-demand certificates
   - **The leader gate is the ACME HTTP transport** (`acmeTransport`,
     [pkg/tls/acme_transport.go](pkg/tls/acme_transport.go)), not the cache.
     autocert orders a certificate *first* and writes the cache *afterwards*, so
     refusing cache writes (`ClusterAwareCache`, kept as a backstop) cannot stop
     a non-leader ordering: it obtains a cert, fails to store it, and retries
     every 30-60 min. That loop burned Let's Encrypt's 5-per-week duplicate
     limit and let every certificate expire (2026-09-17). A non-leader now gets
     `ErrNotLeader` before any request leaves the node. The same transport logs
     every ACME error response *and* 200s carrying `"status":"invalid"` — a
     failed validation is not an HTTP error, and autocert retries silently, so
     this is the only place a 429 or a failed challenge shows up.
     One exemption: a node demoted **while an order is in flight** may still make
     ACME *reads* (POST-as-GET, RFC 8555 §6.3) for `acmeOrderGrace`. Issuance
     happens at finalize and the download that follows is a read, so refusing it
     strands a certificate the CA has already charged to the weekly limit and
     autocert drops it rather than retrying. Reads cannot cause an issuance;
     writes stay refused, and a node that has not been leader within the grace
     does not reach the CA at all.
   - **S3 is the source of truth; never read the local dir first**
     (`FallbackCache`, [pkg/tls/fallback_cache.go](pkg/tls/fallback_cache.go)).
     Every node holds a local copy of every cert it has served, so a local-first
     read never sees the leader's renewal. Challenge keys (`+token`, `+http-01`)
     never touch the local dir: a leftover outlives its 24h validity and shadows
     the token of the next order during cross-node validation.
   - **Keep S3's three answers apart.** "Here it is" and "I don't have it" are
     authoritative; **"I couldn't be reached" is not, and must never surface as
     `autocert.ErrCacheMiss`** — autocert reads a miss as proof no certificate
     exists and orders one, so an outage would have the leader re-order
     everything sitting in the bucket (and generate a fresh ACME account key).
     That path returns `ErrStorageUnavailable`, after trying the local copy.
     Challenge responses are the exception in both directions: they live only in
     S3, so a Get and a Put for one ignore the breaker entirely — refusing either
     fails the validation outright and spends the CA's hourly allowance.
     A cert *absent* from S3 but held locally is served and re-seeded into S3 —
     but only while it is still valid, so a purge of an expired or compromised
     entry is not undone by every peer that still holds a copy:
     otherwise an entry lost from the bucket (`tls delete`, a lifecycle rule, a
     changed prefix) takes every restarted node down for that domain for up to
     60 days, since the leader serves from memory and never learns to re-issue.
   - **A local copy written during an outage is the only copy of that key pair.**
     Markers under `<cache_dir>/.pending` record it, so a restart cannot put S3's
     older copy back over it; a marker that outlived its certificate cannot
     overwrite a newer one in S3 (`supersededInS3`), and one whose certificate is
     gone falls through to S3 rather than reporting a miss.
     The local write and the marker are one step under the lock (`storeLocal`):
     done separately, a read that S3 had answered with the older entry could
     land between them, see nothing pending, and put the old entry over the only
     copy of a freshly issued key pair. A failed local write leaves an existing
     marker alone (the earlier copy is still on disk), and the local write
     ignores the caller's cancellation: autocert's `DirCache.Put` returns
     `ctx.Err()` while its goroutine may still rename the file into place.
     **No lock is ever held across an S3 call.** autocert holds one global mutex
     across `Cache.Get`, so anything a read waits for, every handshake waits for;
     the pending sync round-trips outside the lock and uses `localSeq` to tell
     whether the copy it uploaded is still current.
   - **Read timeouts are sized by what waiting can win**: 1s when a servable
     local copy is in hand, 5s when there is nothing to serve. autocert holds one
     global mutex across `Cache.Get`, so a slow read stalls every handshake.
     A caller's own cancellation (autocert passes the http-01 request's context)
     is not an outage — otherwise any client could open the breaker by
     disconnecting — and challenge Puts ignore the breaker entirely.
   - **No directory sweep to S3.** Only keys this process failed to write during
     an S3 outage are pushed later (`SyncPendingToS3`). A local file says nothing
     about being newer than S3; the former startup sync let a restarted node
     overwrite renewed certificates with stale ones.
   - **The leader maintains every configured domain, both key types**
     (`maintainCertificates`, hourly, first run delayed 2 min for the cluster to
     converge). autocert only renews what it has loaded, and only loads what it
     is asked for in a handshake — a sibling node's hostname never reaches the
     leader. Non-leaders pick certs up from S3: on a handshake once the failed
     state clears (1 min), or when their own renewal timer re-reads the cache.
   - **autocert cannot drop a loaded certificate or stop its timers**, so the
     only reset is replacing the whole `autocert.Manager`
     (`Manager.reload`, [pkg/tls/renewal.go](pkg/tls/renewal.go)). The replaced
     instance is *retired* (its `acmeTransport` refuses everything): its renewal
     timers live on for the life of the process and must never order. `reload`
     first makes the new instance load everything the old one serves, and keeps
     the old one if the cache cannot supply it. It is serialized (`reloadMu`):
     two at once orphan an instance that is never retired, timers still armed.
   - **Only the leader goes through autocert to load a certificate**
     (`currentLeaf`). Elsewhere `GetCertificate` cannot order, and the refusal
     is not free: autocert keeps the failed attempt for a minute and answers
     every handshake for that name from it *without reading the cache*, so a
     certificate the leader publishes meanwhile is ignored — and it costs an RSA
     keygen per domain per pass. A non-leader reads the cache instead.
   - **Never ask autocert what it is serving.** `GetCertificate` *orders* when it
     has nothing, so on the leader a question becomes an ACME order. `reload` and
     `adoptNewerFromCache` read `Manager.served` (recorded by the handshake path
     and the maintenance walk) and verify against the cache with `cachedLeaf`,
     Each record says whether autocert is known to *hold* the certificate
     (`certRecord.held`: recorded by a handshake, or by the leader's walk, which
     goes through autocert). On a non-leader a held record outside its renewal
     window stands — autocert will not look at the cache until the window opens,
     so the cache says nothing about what is served, and recording the cache's
     leaf over it made adoption compare the cache with itself: a certificate the
     leader replaced early never reached the other nodes. Inside the window the
     cache is the guide again, since autocert polls it itself. A record that is
     not held keeps following the cache and is never a reason to reload — a
     handshake loads from the cache directly.
     which accepts exactly what autocert's `cacheGet` accepts — key first,
     nothing trailing the chain. `tls.X509KeyPair` is laxer and would pass a
     hand-placed `cat fullchain.pem privkey.pem` entry that autocert then
     refuses, making the leader re-order and overwrite it. It parses the *whole*
     chain, as autocert's `validCert` does — a corrupt intermediate is enough.
   - **Cache keys are punycode** (`asciiDomain`). autocert runs
     `idna.Lookup.ToASCII` before building a cache key, so a Unicode domain in
     `letsencrypt.domains` is filed as `xn--…`; reading it back under the Unicode
     spelling finds nothing and every swap, adoption and metric label misses.
   - **An expired certificate is not "in service" for reload's purposes.**
     autocert never re-checks what it already holds, so it goes on serving an
     expired certificate while refusing to load one from the cache; counting it
     blocked every reload in exactly the state this branch addresses.
   - **`renew-cert` orders first, replaces after** (`RenewCertificate`). A
     throwaway instance behind a `hidingCache` orders into the shared cache while
     the live instance keeps serving; only then `reload`. Retiring the orderer
     also stops the hiding: its renewal timer would otherwise find nothing to
     load when it fires, be refused, and retry every half hour for the rest of
     the process. Never delete the cache
     entry up front — a failed order (rate limit) would leave the domain with no
     certificate. The call is synchronous: `/api/renew-cert` extends its write
     deadline to 11 min and `mizu-admin` its client timeout, so the operator
     gets the CA's actual answer. Leader only.
     Takes a key type (`--key-type rsa`, `key_type` in the request): both draw on
     the *same* duplicate-certificate budget, so retrying a partial failure must
     not re-order the key type that already succeeded. It also takes a
     `context.Context` (the handler passes `r.Context()`), so an operator who
     gives up does not leave the remaining key types being ordered behind them;
     an order already in flight is allowed to finish, since abandoning one after
     issuance wastes it — and its result is verified with `context.WithoutCancel`,
     because validating it against the dead context would throw away exactly what
     finishing the order was protecting. The handler extends the **read** deadline
     as well as the write one: `ReadTimeout` otherwise bounds the whole request
     once anything reads from the connection.
     The handler reads `domain` and `key_type` from the query *and* the body,
     query winning per field; reading the body only when the query had no domain
     dropped a `key_type` sent alongside a domain in the URL and ordered both.
     `ErrNotInService` ("stored, do not re-run") is a verdict on the whole
     request, given only when every key type asked for was issued and only the
     swap failed — with one still unissued the operator has to re-run, and
     `status: partial` says so.
     `mizu-admin tls delete` is **not** a way to force renewal — the local copy
     re-seeds S3. Use `renew-cert`.
   - **Certs replaced early reach other nodes via `adoptNewerFromCache`**
     (hourly maintenance tick, every node). autocert re-reads the cache only at
     a cert's renewal time, so a forced renewal or a hand-placed S3 entry would
     otherwise be ignored for up to two months. It reloads only when the served
     cert is *outside* its renewal window — inside it autocert polls the cache
     itself, and reloading there would replace the instance on every routine
     renewal.
   - **`mizu_tls_cert_expiry_seconds{domain,key_type}`** is set from the same
     maintenance walk, on *every* node (the ordering half is leader-only; the
     walk is not). The value is the Unix expiry of the certificate that node
     would actually hand out — no extra probing — or `0` when it has none.
     Labelled by key type because the ECDSA and RSA certificates of one domain
     expire at different times (nine days apart in production); `min by (domain)`
     collapses them. An expired *cache* entry also reads as 0, since autocert
     refuses to load one (`validCert`), while an expired certificate already in
     autocert's memory reports its real past expiry — so never write the alert
     as `expiry > 0 and expiry - time() < N`. The record is also updated on the
     handshake path and by `reload`, so the gauge follows a forced renewal
     instead of lagging an hour; a pass that leaves anything missing repeats in
     5 min rather than 60.
   - `ClusterAwareCache.Put` lets a non-leader store a **certificate** (it was
     entitled to order it; see the transport's grace above) but never the ACME
     account key or a challenge response — autocert writes the account key
     *before* it registers, so this is all that stops a node coming up against an
     empty bucket from putting its own key over the leader's.
   - **Known limitation: a replaced autocert instance leaks.** `stopRenew` is
     unexported and nothing reachable calls it, so a reload's renewal timers live
     until the process ends. Retiring stops them *ordering*, not waking: each
     does a cache read (a real S3 GET) per certificate per renewal period.
     The cost is therefore the number of instances ever built
     (`Manager.instancesCreated`), which must stay bounded by operator actions:
     a steady state never reloads
     (`TestMaintenanceDoesNotAccumulateAutocertInstances`), and a reload that
     cannot go ahead builds nothing (`TestFailedReloadCreatesNoInstance`) —
     without that, `adoptNewerFromCache`'s hourly retry leaked one an hour
     whenever one served certificate was newer in the cache and another was
     unloadable. Removing the limitation itself needs either a fork of
     `x/crypto/acme/autocert` exporting `stopRenew`, or serving from our own
     cache-backed store and using autocert only to obtain certificates.
   - Recovery when issued certs were lost: autocert's renewal reuses the private
     key, so a discarded cert is rebuildable from the CT logs (crt.sh) plus the
     key in the old cache entry — [scripts/recover-cert.sh](scripts/recover-cert.sh).

8. **Email Validation** ([pkg/validation/](pkg/validation/))
   - SPF validation (checks sender IP authorization)
   - DKIM validation (verifies email signature)
   - DMARC validation (checks alignment + policy enforcement)
     - **From is read with the submission check's parser** (`parseFromForDMARC`,
       [pkg/validation/address.go](pkg/validation/address.go)): an RFC 2047
       display name in any charset passes through undecoded, and an unquoted
       one with specials such as `,` or `[` is dropped for its angle-addr (not
       one holding an `@` or a `>`, below). net/mail's default parser fails the
       address when the display name begins with an encoded word in a charset
       other than UTF-8, US-ASCII and ISO-8859-1 (windows-1252, iso-8859-2,
       koi8-r, ISO-2022-JP, Shift_JIS, Big5, GB2312, ...), as mail clients
       write one, which junked aligned mail and let a spoof of a `p=reject`
       domain off with junk; the domain's policy now applies. Dropping the name
       covers only a name in front of `<`; the pass-through decoder is what
       reads one in a comment after an addr-spec
       (`francois@example.org (=?windows-1252?Q?Fran=E7ois?=)`), a group's
       name, or a name with a quoted `@`, which the DMARC parse never drops.
     - **An unquoted name holding an `@` is never dropped**, stricter than the
       submission check (which refuses only a token with text on both sides
       of an `@`). RFC 5322 allows white space around an addr-spec's `@`, so
       `ceo @ victim.example <x@attacker.example>` is ceo@victim.example to a
       reader that follows the grammar (Python's legacy parser; net/mail for
       `ceo@ victim.example`), and evaluating the angle-addr passed it on the
       attacker's domain. Which words a reader joins around the `@` cannot be
       told, so `Jane @ Example Corp <jane@example.org>` is refused too. Junk
       without a lookup (`unparseableFromResult`) is the verdict for such a
       From, for one that does not parse even with the name dropped (text
       after the angle-addr, an empty group) or has a `>` in front of its `<`
       (the end of an address missing its `<`, which a lenient reader takes),
       for two `From` headers and for two addresses (RFC 7489 §6.6.1).
     - **The organizational domain's record applies only when the From domain
       has none** (RFC 7489 §6.6.3 step 3, `dmarc.ErrNoPolicy`). A record the
       From domain publishes stays its policy when go-msgauth cannot parse it
       (`unusableDMARCRecord`, step 6): without a valid `p`, or with an invalid
       `sp`, it reads as `p=none` when `rua` holds a syntactically valid URI,
       and as no DMARC processing otherwise, which is the no-record rule (junk
       unless SPF or DKIM aligns). A valid URI has a scheme, something after
       it and no space, and an optional `!` size limit (digits and an
       optional k, m, g or t, in either case). Tag names are case-sensitive
       (RFC 6376 §3.2, whose tag-value syntax §6.3 uses), so `P=reject` is no
       `p`. go-msgauth also refuses a record whose `p` and `sp` are valid in
       two cases where RFC 7489 would apply its `p`: a tag go-msgauth refuses
       (`ri=0`, which RFC 7489's ABNF allows; `pct=150`, outside §6.3's
       0-100; `adkim=relaxed`; a piece without `=`), and an upper-case policy
       (`p=Reject`), a valid `p` as written (§6.4's ABNF literals ignore case)
       that only go-msgauth's case-sensitive parse refuses. Such a record is
       no DMARC processing whatever its `rua`, as on main; both cases are open
       (applying `p` adds 550s). A failed lookup, temporary or not, does not
       fall back either. Falling back on any error put a parent's `p=reject`
       on a subdomain's misspelt `p`: a 550 the subdomain never asked for. An
       answer with no DMARC1 record among its `v=` records is no record; a
       record is DMARC's only when it starts with `v=` and its version is
       exactly `DMARC1` (§6.3; `v=dmarc1` is not). A DMARC1 record next to a
       malformed `v=` record of another kind is the domain's record, and its
       policy applies, whatever the order of the answer (step 2 discards the
       other; go-msgauth stopped at the malformed one when it came first, so
       the order decided whether the domain's own policy applied); of two
       DMARC1 records the first applies, as go-msgauth takes it (step 5 would
       discard both; open).
   - ARC validation and signing (Authenticated Received Chain - preserves authentication through forwarding)
   - MX record validation for sender domains:
     - Checks if sender domain can receive mail (MX records, or A/AAAA fallback per RFC 5321)
     - Validates sender can receive bounce messages and replies
     - **Public Suffix List (PSL) validation**: Conservative approach prevents false positives from outdated PSL
       - Always rejects: RFC-defined invalid TLDs (`.local`, `.internal`, `.localhost`, `.invalid`, `.test`, `.example`, `.onion`)
       - Always rejects: Bare TLDs (`com`, `co.uk`)
       - Safe with outdated PSL: Unknown TLDs pass through to DNS check
     - Blocks reserved/test domains: `localhost`, `example.com`, `example.org`, `example.net`, `test.com`, `test`, `invalid` (per RFC 2606)
     - Multi-layer validation: blacklist → PSL (conservative) → DNS (MX/A/AAAA)

9. **Message Header Validation & Fixing** ([pkg/smtp/headers.go](pkg/smtp/headers.go))
   - Configurable handling of missing Message-ID and Date headers via `[server.validation]`
   - Three actions: `"reject"` (submission default), `"fix"` (relay default), `"none"`
   - Automatic header generation: RFC-compliant Date timestamps and unique Message-IDs
   - Case-insensitive header detection

### Configuration System

- TOML-based configuration ([pkg/config/](pkg/config/))
- `Config` struct in [pkg/config/types.go](pkg/config/types.go) defines all settings
- Environment variables supported for secrets: `DESTINATION_AUTH_TOKEN`, `DELIVERY_AUTH_TOKEN`, `AUTH_TOKEN`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `HEALTH_PASSWORD`, `CLUSTER_SECRET_KEY`
- Default values defined in `DefaultConfig()`

**Message Validation Configuration:**
- `[server.validation]` section controls header validation behavior
- `missing_headers_action`: "reject" | "fix" | "none"
  - **"reject"** (default for submission): Reject emails missing Date or Message-ID headers
  - **"fix"** (default for relay): Add missing headers before forwarding
  - **"none"**: Allow through without modification
- The null sender `<>` is accepted on relay servers (bounces need it) unless
  `junk.reject_null_sender` is set. On submission it goes through `allowed_from`
  like any sender, which refuses it. There is no separate setting

**Injected Headers Configuration:**
- Per-server `[[server]]` toggles for the X-Mizu-* headers added before
  delivery (each defaults to true; the `Received` header — which carries the
  trace ID as its `id` token — is always added regardless):
  - `enable_trace_id_header`: `X-Mizu-Trace-ID`
  - `enable_auth_results_header`: `X-Mizu-Authentication-Results` — mailqueuer
    parses this header at ingest for the ledger's auth verdicts; disabling it
    means empty verdicts on `ingested` rows
  - `enable_junk_header`: `X-Mizu-Junk` — governs only this header;
    `junk.apply_action` adds its own marker (e.g. `X-Spam`) independently, and
    rspamd's forwarded `add_headers` (X-Migadu-*) bypass these toggles entirely
  - `enable_envelope_to_header` decides who stamps `X-Envelope-To`, and with
    it the shape of delivery (`deliverSynchronous`). On (default): Mizu stamps
    it, which needs a copy per recipient, so one POST per recipient - works
    with any backend. Off: ONE POST for the whole message with every recipient
    in `X-Mail-To` (comma-separated), all-or-nothing as far as the sender can
    tell; only for a backend that splits `X-Mail-To` and stamps the header
    itself (mailqueuer does, at delivery). A 404 or 403 answering a POST with
    several recipients names none of them, so it is a temporary `451 4.4.0`,
    not a 550 that bounces the message for all of them; only a POST with one
    recipient - every POST in the default mode - gets the permanent reply
    (`deliverRequest`; `TestAudit_Delivery404IsCachedOnlyForASingleRecipient`,
    `TestAudit_Delivery403ForSeveralRecipientsIsTemporary`,
    `TestAudit_PerRecipientDelivery404Or403IsPermanent`). A sender-supplied
    `X-Envelope-To` is stripped either way
  - Any `X-Mizu-*` header the sender supplied is stripped first
    (`stripHeaderPrefix` in `InjectMizuHeaders`), whatever the toggles:
    otherwise, with `enable_auth_results_header` off, mailqueuer would record a
    forged verdict as Mizu's. Contract modeled in mailqueuer's
    `spec/Mailqueuer/Auth.lean`
- Replaced the former all-or-nothing `disable_mizu_headers` (forward-only, no
  fallback). Unknown/stale config keys produce a startup stderr warning
  (`warnUndecodedKeys` in [pkg/config/loader.go](pkg/config/loader.go))

**SMTPUTF8 is not supported (RFC 6531):**
- Recipient lookups are byte-exact with no IDNA normalisation and the LMTP
  backend takes ASCII addresses only, so an internationalised message
  accepted at SMTP time fails after the `250`. `applyEhloCompat`
  ([cmd/mizu-server/main.go](cmd/mizu-server/main.go)) therefore leaves the
  capability off: it is not advertised and `MAIL FROM:<...> SMTPUTF8` gets
  `555 5.5.4` from go-smtp (v1.0.3 answers a parameter of an extension it
  does not offer with 555, RFC 5321 §4.1.1.11).
- **Not advertising is only half of it.** The go-smtp address parser copies
  raw bytes, so a UTF-8 address sent *without* the parameter still reaches
  the session. `Session.Mail` and `Session.Rcpt` refuse any non-ASCII
  envelope address with `553 5.6.7` (`ErrNonASCIIAddress`,
  [pkg/smtp/errors.go](pkg/smtp/errors.go)), the reply RFC 6531 §3.7.1
  prescribes. The former `smtputf8 = true` knob was dropped rather than kept:
  it accepted the parameter and discarded it, so an operator could enable
  "support" and get nothing. Offering the extension needs, together: the
  `Received` protocol token `UTF8SMTP[S][A]` (RFC 6531 §4.3), a marker in the
  delivery POST the backend can act on, and backend EAI support.

**Received header privacy (`strip_client_identity`):**
- Per-server `[[server]]` `*bool` that omits the `from <HELO> (<client IP>)`
  clause from the `Received` header this server stamps, yielding
  `Received: by <host> with ESMTPS id <trace>;`. The trace ID is retained so
  hops stay correlatable with our own logs; a deliberate deviation from
  RFC 5321 §4.4, which recommends recording the source.
- Defaults to **true on submission**, **false on relay**: on submission the HELO
  name and client IP identify the end user's machine and home/mobile network,
  and stamping them publishes that to every recipient; on relay the full trace
  is kept because downstream receivers use it for SPF/DMARC forensics and loop
  detection. Set explicitly to override either default.
- Resolved by `ServerConfig.StripsClientIdentity()` and materialized in
  `ApplyDefaults`; threaded into `buildReceivedHeader` via `InjectMizuHeaders`
  ([pkg/smtp/headers.go](pkg/smtp/headers.go)). Independent of the X-Mizu-*
  toggles above — it governs only the `Received` `from` clause.

**Legacy cipher suites (`[server.tls] extra_cipher_suites`):**
- Per-server list of TLS 1.0-1.2 suites to accept **in addition to** Go's secure
  defaults, named as in `tls.CipherSuites()`/`tls.InsecureCipherSuites()` (e.g.
  `extra_cipher_suites = ["TLS_RSA_WITH_AES_128_CBC_SHA"]`). Empty everywhere
  except where an appliance needs it. TLS 1.3 is unaffected — Go does not make
  its suites configurable.
- **Assigning `CipherSuites` at all is the mechanism.** Go gates its disabled
  suites by GODEBUG (RSA key exchange since 1.22, 3DES since 1.23) *only* on the
  nil path: `defaultCipherSuites()` filters them out, while any explicit list is
  filtered from the full supported set instead. So naming a suite restores it
  for that listener with no process-wide `GODEBUG=tlsrsakex=1`, which would also
  hit every other listener and our own outbound HTTP client.
- **Additive, never substituted** (`ServerTLSConfig.CipherSuites()`,
  [pkg/config/types.go](pkg/config/types.go)). Assigning only the named suites
  would silently drop ECDHE for every other client on the listener. It cannot
  downgrade a modern sender regardless: `cipherSuitesPreferenceOrder` ranks every
  ECDHE suite above every RSA key exchange one and the server picks the first the
  client also offers, so a legacy suite is reachable only by a client offering
  nothing better. `TestLegacyClientHandshake` asserts all three properties
  against real handshakes.
- Why it exists: embedded appliances whose TLS stack predates ECDHE — a UPS
  network management card offered only RSA/DHE with CBC/3DES/RC4/DES, sharing no
  suite with Go's defaults, and failed STARTTLS on submission (2026-09-17). Such
  a client still negotiates TLS 1.2, so **do not lower `min_tls_version` for
  this** — the cipher list is the whole problem.
- Requires an **RSA** certificate, since RSA key exchange cannot be negotiated
  against an ECDSA one. That works out: the leader maintains both key types, and
  such a client offers no ECDSA suite, which is exactly how autocert (and
  `certHello`) selects the `+rsa` cache entry — including through the SNI-less
  default-domain fallback, which copies the hello and overrides only `ServerName`.
- Cost is forward secrecy, so credentials sent over such a session become
  decryptable if that RSA key later leaks. Give an appliance its own credential.
  Unknown suite names fail startup; enabled ones log a `Warn` at listener setup.

**Authentication Configuration (for submission servers):**
- `[server.auth]` section configures SMTP AUTH for ports 587/465
- `enabled`: Enable SMTP AUTH (advertise AUTH in EHLO response)
- `required`: Require authentication before MAIL FROM (implies enabled=true)
- `url`: HTTPS endpoint for authentication (must use https://)
- `auth_token`: Bearer token for authentication API (supports env var: `${AUTH_TOKEN}`)
- Authentication API contract (GET request with URL interpolation):
  ```
  GET /api/users/{email}?ip={ip}
  Authorization: Bearer {auth_token}

  // Response (user found)
  {
    "identity": "user@example.com",                   // Address this login acts as (optional; see Master access)
    "password_hashes": ["$2a$10$...", "$2a$10$..."],  // Array of password hashes (bcrypt, SSHA512, SHA512)
    "allowed_from": ["user@example.com", "alias@example.com", "*@team.example.com", "/^user\\+.*@example.com/"]
  }

  // Response (user not found)
  404 Not Found

  // Response (user denied submission — e.g. rcptd deny_smtp list)
  403 Forbidden
  ```
- Auth-backend status semantics: **200** = verify the returned hashes locally;
  **404** = user unknown (AUTH rejected, the only permanent failure);
  **403** = user denied submission (AUTH rejected, but temporary — the account
  exists and the deny can be lifted); any other status = backend error
- AUTH failures map to two SMTP replies. The dividing line is whether the
  **account exists**, not whether the credential was correct:
  - **535 5.7.8 (permanent)** — backend 404 only. The address is not in the
    table, so no retry can ever make it work and the client should say so.
  - **454 4.7.0 (temporary)** — *everything else that fails*: wrong password,
    an unusable/corrupt stored hash, a 200 carrying no hashes, a 403 denied
    account, and any backend 5xx/timeout. Each of these can start working with
    no change by the client, so a permanent reply would make clients discard a
    password that is about to be valid again.
  - The mechanism is `Authenticator.Authenticate`'s return pair
    ([pkg/smtp/server.go](pkg/smtp/server.go)): `(false, nil)` is the *only*
    permanent verdict. `fetchCredentials` returns the `errUserUnknown` sentinel
    for a 404 and an ordinary error for everything else; the two call sites in
    `AuthenticateWithIP` translate that sentinel into `(false, nil)` —
    **change one and you must change the other** (the second is the
    credentials-cache refetch branch, live only when `auth.cache.enabled=false`).
  - **Never key this decision off `len(PasswordHashes) == 0`.** An empty hash
    list arrives for a 404, a 403, *and* a 200 for an account with no credential
    set — three cases with two different verdicts. Use the HTTP status.
  - `auth_session.go` checks the error **first**, so an implementation that
    signals a rejection with an error can only ever be too lenient, never too
    harsh.
  - A wrong password is returned as an error wrapping `ErrCredentialRejected`
    ([pkg/smtp/auth.go](pkg/smtp/auth.go)). The reply is still 454, but that
    sentinel is what makes `auth_session.go` record the attempt with the
    `AuthRateLimiter`; a plain error (backend failure, 403) is never counted.
    Drop the sentinel and password guessing against existing accounts becomes
    unlimited again.
  - Known trade-off: 535 vs 454 is a mailbox-enumeration oracle on the
    submission port, accepted so clients can distinguish "no such address" from
    "server down". The `AuthRateLimiter` tiers bound the probing.
- **The header From is authorized, not just the envelope**
  (`authorizeHeaderSenders`, called from `validateHeaders`). Every address in
  `From` and `Sender` goes through `ResolveSender` — the same `allowed_from`
  verdict as MAIL FROM — and a failure is 550 5.7.1. Envelope and header need not
  be equal (VERP, aliases); each must be authorized. An unparseable header or a
  second `From` is rejected for authenticated sessions. Before this the header was
  unchecked, so a mailbox could present as any other and get it DKIM-signed.
  - **An unquoted display name is not malformed**
    (`validation.ParseHeaderAddresses`; DMARC reads From the same way but never
    drops a name holding an `@`, see Email Validation).
    `Alfred @ Wear Zoor <a@b>` and `Zoor, Alfred <a@b>` are invalid RFC 5322,
    but clients that build the header by hand send them, receivers take the
    angle-addr, and nothing refused them before the header check existed — it
    broke a customer's working flow the day it shipped (2026-10-15). When the
    strict parse fails, the header is parsed again from its first `<` with the
    name dropped; only the address is authorized, so the name's syntax is not
    our concern. Except where the name could itself be read as an address: a
    token with text on both sides of an `@` (`ceo@big.example <me@mine>`,
    `me@mine <me@mine>`) stays malformed, since a lenient receiver may take it
    as a second sender that the strict path would refuse as unauthorized.
  - **Malformed is 5.6.0, unauthorized is 5.7.1.** What does not parse even
    leniently — no angle-addr, an empty group, a second `From`, text after the
    address — is a client bug and gets `550 5.6.0 malformed From header …`
    telling the user to quote the name; "not allowed" sent them hunting a
    missing permission. Rejected rather than accepted as-is: there is no
    address a receiver could agree on. The reject log carries the raw header
    as `value`; its `from` field is the envelope.
- `allowed_from` entries may be exact addresses, `*@domain` wildcards, or
  `/regex/` patterns (rcptd's regex_sender_login pass-through, matched
  case-insensitively against MAIL FROM with substring semantics like Postfix pcre)
- **Master access (`user@domain@SUFFIX` logins).** Sora accepts support logins
  where a suffix after a second `@` is a master username or remotelookup token
  (`sora/server/address.go`). The suffix names the *credential*; the address it
  acts as is the base address, which rcptd resolves and returns as `identity`.
  Mizu never derives it — an absent or empty `identity` means no rewrite, so a
  backend that does not serve the field behaves exactly as before.
  - `ResolveSender` ([pkg/smtp/auth.go](pkg/smtp/auth.go)) authorizes a MAIL
    FROM and returns the address to send as. A FROM equal to the login string
    resolves to `identity`; every other FROM is authorized as sent, so a master
    credential cannot send as a third party — the resolved address still has to
    pass `allowed_from`. `CanSendAs` is now a wrapper over it.
  - `Session.Mail` applies the resolution to the envelope *before* anything
    downstream reads the sender, so stats, rate limiting, the spam check and the
    envelope handed to mailqueuer all carry the identity rather than a login
    string whose "domain" is the master username.
  - `SenderIdentity` answers "is this session acting as someone else" from the
    credentials cache only (never a refetch — `Session.Mail` asks on every
    message). `Data` then calls `rewriteFromHeader`
    ([pkg/smtp/headers.go](pkg/smtp/headers.go)) when — and only when — the
    session has an identity and the `From` header holds exactly the login
    string. Deliberately independent of the envelope decision: a client that
    put the base address in MAIL FROM but the login in `From` must still have
    the header fixed.
    The display name is kept: `Support <user@dom@TOKEN>` → `Support <user@dom>`.
    Clients that prefill their compose form from the login string (Sora's
    webmail does) would otherwise publish the master username to every
    recipient and leave `From` unparseable for DMARC alignment.
  - Mizu only *verifies* DKIM; Strela signs, so the rewrite lands before the
    signature.
  - With an empty `allowed_from`, the fallback compares MAIL FROM against the
    **identity**, never the raw login — a suffixed login is not an address.
- MAIL FROM is authorized as the exact envelope address
  (`normalizeEnvelopeSender`, `isPlainEnvelopeAddress`): never run
  `extractEmail` on an envelope path, and addresses with `<`, `>` or more than
  one `@` are refused. go-smtp unquotes `"<a@x>"@victim` into `<a@x>@victim`.
- The credentials cache and the limiter key on the lowercased login; a cache
  miss in `ResolveSender` refetches instead of rejecting.
- Password verification happens **locally** (never send passwords over network)
- Supports multiple password hashes per user (tries all until one matches)
- URL supports `$email` and `$ip` placeholders for interpolation
- Authenticated messages include `X-Auth-User` header in delivery to backend
- Rate limiting supports `AUTHENTICATED_USER` dimension for per-user limits

**Recipient Validation Configuration:**
- `[server.recipient_validation]` section enables validation during RCPT TO phase
- `enabled`: Enable recipient validation before accepting message body
- `url`: HTTPS GET endpoint with URL interpolation (supports `$ip`, `$ptr`, `$helo`, `$from`, `$email`)
- `auth_token`: Bearer token for validation API
- HTTP status code semantics:
  - **200 OK**: Recipient accepted (optional JSON body with `message` field)
  - **404 Not Found**: User unknown (reject with "User unknown")
  - **403 Forbidden**: Delivery not authorized (sender blocked by recipient)
  - **450**: Temporary failure with custom message (SMTP 4xx - retry later)
  - **429 Too Many Requests**: Rate limit exceeded (temporary failure)
  - **502/503/504**: Temporary backend failures (retry later)
- Response body can be JSON `{"message": "custom text"}` or plain text
- For 450 status code, response body can include JSON `{"message": "custom text", "temporary": true}` to provide custom message for temporary failure
- Successful validations cached for 5 minutes (configurable)
- Provides early rejection before DATA phase, reducing bandwidth and processing
- **An address mailqueuer's ingest would refuse is refused at RCPT TO**, with
  `553 5.1.3` (`validRecipient` in `Session.Rcpt`, before the recipient is
  recorded, so it never reaches this API, the spam check or the delivery POST).
  `RCPT TO:<user@gmail>` (2026-10-24) was accepted, then refused by ingest with
  a 422 that Mizu reported as a 451, so the client retried a permanent typo for
  days, and every recipient listed before it was delivered again on each retry.
  - The rule is `emailutil.IsValidEmail`, imported rather than copied so it
    cannot drift from ingest: one `@`, no space or control character, a dot in
    the domain, none leading, trailing or doubled. go-smtp strips the quotes
    from a quoted local part, so `"a@b"@example.com` and `"john doe"@example.com`
    reach the session as `a@b@example.com` and `john doe@example.com`.
  - **A comma is refused on top of it.** Ingest splits `X-Mail-To` on commas
    and go-smtp copies the domain unchecked, so `user@a.com,b.com` passes
    `IsValidEmail` and still fails at ingest, and `",bob"@example.com` would be
    delivered to `bob@example.com`.
  - **Address literals are refused, both families**
    (`ErrRecipientAddressLiteral`, `553 5.1.2`: the syntax is valid, the
    system is not deliverable): a literal never names a hosted domain.
  - Skipped in `--local` mode, which delivers nowhere (`me@localhost`).
    MAIL FROM is not checked.
  - **Backstop: a 422 at delivery is `553 5.1.3`** (`IsInvalidRecipient`,
    `deliverRequest`), not the catch-all 451, so an ingest rule the RCPT
    check does not mirror cannot start the retry loop again. Not gated on the
    recipient cache, unlike a 404, nor on the number of recipients, unlike a
    404 or 403. The DATA reply covers the whole message, so a 422 for a later
    recipient bounces a message the earlier ones already received; the RCPT
    check is what keeps this path unreachable.
- **A recipient in the delivery recipient cache is refused at RCPT TO** with
  `550 5.1.1`, for that recipient alone (`Session.Rcpt`). The cache is the
  distributed tracker's (`distributed.enabled`, `recipient_cache_ttl_seconds`):
  addresses a one-recipient delivery POST got a 404 for, gossiped.
  - An address this API accepts is not looked up. Its entry is cleared, but
    only on this node: a peer still holding it can gossip it straight back.
  - The cache is read nowhere else. It used to be read again at delivery, so
    an entry gossiped back between RCPT and DATA refused the message, with the
    one DATA reply, for every recipient.
  - Tests: `TestAudit_CachedUnknownRecipientIsRefusedAtRcpt`,
    `TestAudit_RecipientCacheIsNotReadAtDelivery`,
    `TestAudit_ValidatedRecipientIsNotRefusedByTheRecipientCache`,
    `TestAudit_ValidatedRecipientIsNotRefusedByAnEntryGossipedBack`.

**DNS Checks Configuration:**
- `[server.dns_checks]` section controls connection-time DNS validation
- `require_rdns`: Reject connections whose IP has no PTR (reverse DNS) record
- `rdns_whitelist_ips`: IPs/CIDRs exempt from `require_rdns` (e.g., `["1.2.3.4", "10.0.0.0/8"]` for monitoring probes or internal hosts)
  - Exempts only the rDNS requirement — reputation checks still apply (use `reputation.whitelist_ips` to bypass those)
  - Entries are validated at startup; invalid IPs/CIDRs fail config validation
  - Sessions admitted without a PTR record interpolate `$ptr` as an empty string in sender/recipient validation URLs
- `require_sender_mx`: Require sender domain to have MX records
- `require_resolvable_helo`: Require HELO hostname to have DNS records

### Storage Backend Configuration

Mizu supports two storage backends for TLS certificates and stats synchronization:

1. **S3 (default)** - For production clusters
   ```toml
   [storage]
   backend = "s3"
   s3_endpoint = "s3.amazonaws.com"
   s3_bucket = "mizu-storage"
   s3_prefix = "certs/"
   s3_access_key = "..." # Or via S3_ACCESS_KEY env var
   s3_secret_key = "..." # Or via S3_SECRET_KEY env var
   s3_region = "us-east-1"
   ```

2. **Filesystem** - For single-node deployments
   ```toml
   [storage]
   backend = "filesystem"
   filesystem_path = "/var/lib/mizu/storage"
   ```

**When to use filesystem backend:**
- Single-node deployments without clustering
- Development/testing environments
- Scenarios where S3 is not available or desired
- Lower operational complexity

**Implementation:** [pkg/storage/](pkg/storage/) provides a `Backend` interface with both `S3Backend` and `FilesystemBackend` implementations

### Distributed Features Require Cluster Mode

Several features require `cluster.enabled=true`:
- Distributed connection tracking (`smtp.distributed.enabled`)
- Rate limit gossip (`smtp.rate_limit.gossip_enabled`)
- TLS autocert with leader election
- Reputation stats sync (uses S3 + memberlist)

## Testing Patterns

- **Unit tests**: Standard Go tests in `*_test.go` files
- **Integration tests**: E2E tests in `pkg/smtp/*_e2e_test.go` (use `-run E2E` to run)
- **Benchmarks**: DNS and rate limiter benchmarks exist
- **Mock testing**: Uses interfaces for testability (e.g., `poster.HTTPClient`)

### Manual SMTP Testing

```bash
# Start server in local mode
./mizu-server --local &

# Test with telnet
telnet localhost 25
> EHLO test.local
> MAIL FROM:<sender@example.com>
> RCPT TO:<recipient@example.com>
> DATA
> Subject: Test
>
> This is a test.
> .
> QUIT
```

## Important Implementation Details

### Panic Recovery & Graceful Shutdown

- **ALL goroutines MUST use `logging.SafeGo()`** ([pkg/logging/recovery.go](pkg/logging/recovery.go))
  - Prevents WaitGroup leaks on panics
  - Logs stack traces
  - Example: `logging.SafeGo(logger, "goroutine-name", func() { ... })`

- **Graceful shutdown** ([cmd/mizu-server/main.go](cmd/mizu-server/main.go:655-698)):
  1. Stop accepting new connections (close `ShutdownChan`, close listener)
  2. Wait for active sessions with timeout (`ActiveSessionsWg`)
  3. Stop stats manager
  4. Stop health server

### DNS Resolution

- Custom DNS resolvers supported via `dns.resolvers` config
- Round-robin + failover + caching implemented in [pkg/dns/resolver.go](pkg/dns/resolver.go)
- Default uses OS resolver
- Caching wrapper: [pkg/dns/caching_wrapper.go](pkg/dns/caching_wrapper.go)

### Stats System Architecture

- **Event-driven**: Components emit events → ring buffer → async workers → stats manager
- **Vector clocks** ([pkg/cluster/vectorclock.go](pkg/cluster/vectorclock.go)) for distributed state merging
- **S3 export/import** for cross-cluster synchronization
- **LRU eviction** when limits exceeded

### Rate Limiting

- Multi-dimensional: Can combine keys (IP, FROM, FROM_DOMAIN, TO, TO_DOMAIN, AUTHENTICATED_USER)
- Fixed window per dimension and key, not a sliding one (`connectionWindow`):
  the count starts over once `window_seconds` has passed since the window
  opened, so a burst straddling the reset can pass up to twice the limit
  within one window's length (`TestRateLimiter_FixedWindow`)
- Gossip-based cluster-wide enforcement (optional)
- Whitelist support: IPs are exempted from ALL rate limit dimensions. Sender
  domains/addresses are matched against MAIL FROM, so they never lift a
  `connections` dimension (charged at the greeting, before MAIL FROM). On an
  authenticated session (MAIL FROM verified via `allowed_from`) a match lifts
  every other dimension; unauthenticated, MAIL FROM is whatever the client
  typed, so a match lifts only the dimensions keyed on the sender alone, every
  key FROM or FROM_DOMAIN (`dimensionKeyedSolelyOnSender`). One that also has
  an IP, TO or TO_DOMAIN key (`keys = ["IP", "FROM"]`, `["FROM", "TO"]`) is
  not lifted: it limits what one host sends, or one recipient receives, as
  that sender, and a typed MAIL FROM vouches for neither; lifting it made
  claiming a whitelisted address a free pass through those limits. Tests:
  `TestAudit_UnverifiedWhitelistedSenderLiftsOnlySenderOnlyDimensions`,
  `TestAudit_WhitelistedSenderInASessionIsLiftedOnlyWhenLoggedIn`,
  `TestAudit_WhitelistedSenderNeverLiftsAConnectionsDimension`,
  `TestAudit_WhitelistedIPLiftsEveryDimension`. To let a relay peer past IP
  limits, whitelist its IPs
  - `whitelisted_ips`: IPs/CIDRs bypass rate limits (e.g., ["1.2.3.4", "10.0.0.0/8"])
  - `whitelisted_domains`: Entire sender domains, exempt as above (e.g., ["trusted.com"])
  - `whitelisted_senders`: Specific sender addresses, exempt as above (e.g., ["admin@example.com"])
  - Case-insensitive matching (domains/senders)
  - **External files + hot reload**: each kind also accepts a file path — `whitelisted_ips_file`,
    `whitelisted_domains_file`, `whitelisted_senders_file` (one entry per line; blank lines and
    `#` comments ignored). File entries are unioned with the inline arrays and re-read
    automatically when the file changes on disk (`whitelist_reload_interval_seconds`, default 10).
    A missing/unreadable file logs a warning and is treated as empty until it appears.
    Implementation: [pkg/smtp/rate_limit_whitelist.go](pkg/smtp/rate_limit_whitelist.go) (atomic snapshot swap, lock-free read path)
- Each dimension is checked and charged at exactly one SMTP stage, the one its
  `unit` names (`RateLimitDimension.EffectiveUnit` in [pkg/config/types.go](pkg/config/types.go),
  `stageForUnit` in [pkg/smtp/rate_limiter.go](pkg/smtp/rate_limiter.go)):
  `connections` (charged in `NewSession` when a greeting opens a session: a
  connection's first HELO/EHLO and the one after STARTTLS, so a STARTTLS
  connection costs 2; a repeated greeting keeps its session and costs nothing,
  before AUTH or after; the charge is made when the greeting passes the rate
  limit, so one refused later in `NewSession` by the connection limit, rDNS or
  reputation still counts; keys must all be IP), `messages` (per MAIL FROM; no
  TO / TO_DOMAIN key), `recipients` (per RCPT
  TO; any keys). Omitted, the unit is `recipients` when a key is TO or
  TO_DOMAIN and `messages` otherwise: **an IP-only dimension counts messages,
  not connections** (it counted greetings before, so one connection could send
  unlimited mail under it). It does not limit connection rate: a connection
  that never gets a MAIL FROM to the rate-limit check costs nothing, and an
  over-limit IP is refused at MAIL FROM, after `NewSession`'s DNSBL / rDNS and
  MAIL FROM's sender validation, SPF and MX lookups. A connection throttle,
  refused at EHLO before any of those, is a dimension of its own with
  `unit = "connections"`. Validation refuses an unknown unit, a key not yet
  known at the unit's stage, a name used twice (case-insensitive: windows are
  kept under the name) and a negative `window_seconds` (0 or omitted = 60,
  `EffectiveWindowSeconds`). A check that is refused charges nothing (all
  dimensions are checked before any is incremented). Every refusal, whatever
  the stage (a refused greeting, MAIL FROM or RCPT TO), counts once in
  `SMTPMessagesRejected` (`mizu_smtp_messages_rejected_total`) with reason
  `rate_limit`. Tests:
  `pkg/smtp/rate_limit_unit_test.go`, `pkg/config/rate_limit_unit_test.go`,
  and `TestAudit_ConnectionsUnitIsChargedPerSessionNotPerGreeting` (repeated
  greetings and STARTTLS on the wire)
- Configured via `smtp.rate_limit.dimensions` array

## Workflow Orchestration

### 1. Plan Node Default
- Enter plan mode for ANY non-trivial task (3+ steps or architectural decisions)
- If something goes sideways, STOP and re-plan immediately - don't keep pushing
- Use plan mode for verification steps, not just building
- Write detailed specs upfront to reduce ambiguity

### 2. Subagent Strategy
- Use subagents liberally to keep main context window clean
- Offload research, exploration, and parallel analysis to subagents
- For complex problems, throw more compute at it via subagents
- One task per subagent for focused execution

### 3. Self-Improvement Loop
- After ANY correction from the user: update tasks/lessons.md with the pattern
- Write rules for yourself that prevent the same mistake
- Ruthlessly iterate on these lessons until mistake rate drops
- Review lessons at session start for relevant project

### 4. Verification Before Done
- Never mark a task complete without proving it works
- Diff behavior between main and your changes when relevant
- Ask yourself: "Would a staff engineer approve this?"
- Run tests, check logs, demonstrate correctness

### 5. Demand Elegance (Balanced)
- For non-trivial changes: pause and ask "is there a more elegant way?"
- If a fix feels hacky: "Knowing everything I know now, implement the elegant solution"
- Skip this for simple, obvious fixes - don't over-engineer
- Challenge your own work before presenting it

### 6. Autonomous Bug Fixing
- When given a bug report: just fix it. Don't ask for hand-holding
- Point at logs, errors, failing tests - then resolve them
- Zero context switching required from the user
- Go fix failing CI tests without being told how

### 7. Git Command Usage
- **ALWAYS** use `--no-pager` flag with git commands that may trigger a pager
- This prevents commands from blocking while waiting for pager interaction
- Examples:
  - `git --no-pager diff`
  - `git --no-pager log`
  - `git --no-pager show`
  - `git --no-pager status` (if verbose output expected)
- Alternative: Set `GIT_PAGER=cat` environment variable for the command
- **NEVER** commit alone - always ask user first before creating commits
- **NEVER** use `git push --force` or `git push -f` - always ask user for permission first
- Force push to main/master branches is especially dangerous and should always be explicitly confirmed

## Task Management

1. **Plan First**: Write plan to tasks/todo.md with checkable items
2. **Verify Plan**: Check in before starting implementation
3. **Track Progress**: Mark items complete as you go
4. **Explain Changes**: High-level summary at each step
5. **Document Results**: Add review section to tasks/todo.md
6. **Capture Lessons**: Update tasks/lessons.md after corrections

## Core Principles

- **Simplicity First**: Make every change as simple as possible. Impact minimal code.
- **No Laziness**: Find root causes. No temporary fixes. Senior developer standards.
- **Minimal Impact**: Changes should only touch what's necessary. Avoid introducing bugs.

## Development Workflow

1. **Making changes to core SMTP logic**: Edit [pkg/smtp/server.go](pkg/smtp/server.go), run E2E tests
2. **Adding new configuration options**:
   - Add field to appropriate struct in [pkg/config/types.go](pkg/config/types.go) (e.g., `ServerConfig`, `ServerValidationConfig`)
   - Update `DefaultConfig()` with sensible default if applicable
   - Add validation in `ServerConfig.Validate()` or `Config.Validate()` if the field has restricted values
   - Update [config.toml.example](config.toml.example) with examples and documentation
3. **Modifying validation logic**: Edit files in [pkg/validation/](pkg/validation/)
4. **Cluster/gossip changes**: Work in [pkg/cluster/](pkg/cluster/)
5. **Adding metrics**: Use prometheus client from [pkg/metrics/](pkg/metrics/)

## Code Change Policy

**IMPORTANT: Always make forward-only changes. Never implement backward compatibility or deprecated code paths.**

When refactoring or changing configuration structure:
- **DO**: Make clean, forward-only changes that require users to update their configuration
- **DO**: Remove old code paths and configuration options entirely
- **DO NOT**: Add "fallback to old config" logic or "deprecated but still supported" code paths
- **DO NOT**: Keep deprecated configuration options "for backward compatibility"
- **DO NOT**: Add comments like "DEPRECATED" or "legacy support"

Example of what NOT to do:
```go
// BAD - Don't do this
deliveryCfg := serverCfg.Delivery
if deliveryCfg.URL == "" {
    // Fallback to global for backward compatibility
    deliveryCfg = globalCfg.Delivery
}
```

Example of what TO do:
```go
// GOOD - Forward-only
deliveryCfg := serverCfg.Delivery
```

**Rationale**: Backward compatibility code adds complexity, increases maintenance burden, and delays adoption of better designs. Breaking changes with clear migration paths are preferable to maintaining legacy code paths indefinitely.

## Common Gotchas

1. **Distributed features require cluster mode**: Always check `cluster.enabled` before enabling distributed features
2. **Graceful shutdown timeout**: Default 60s, configurable via `smtp.shutdown_timeout_seconds`
3. **S3 is required for production**: Used for certs AND stats sync (if enabled)
4. **TLS minimum version**: Only TLS 1.2 and 1.3 supported (1.0/1.1 deprecated)
5. **Autocert leader election**: Only works with cluster mode enabled
6. **Rate limit dimensions**: Must specify at least one dimension if rate limiting enabled
7. **No internal queue**: Mizu is a synchronous relay - SMTP transaction completes ONLY after backend delivery succeeds or all retries exhausted
8. **Message loss prevention**: Relies on sender MTA retry window (24-48 hours) and backend high availability - no persistent queue

## Module Information

- Module path: `migadu/mizu`
- Go version: 1.25.0
- Key dependencies:
  - `github.com/migadu/go-smtp` - SMTP protocol implementation, a hard
    fork of `emersion/go-smtp` under its own module path since v1.0.0:
    imported as `github.com/migadu/go-smtp` and required by tag, with no
    `replace` (relay-specific behavior: no line-length limit during DATA,
    a repeated EHLO may keep its session (see Connection Tracking), STARTTLS
    hardening; it owns the read deadline, see Session timeouts). Pin a tag that
    exists on the fork: a `replace` to a tag later deleted from GitHub
    builds only where proxy.golang.org still has it cached, and not at all
    with `GOPRIVATE=github.com/migadu/*`.
  - `emersion/go-message` - message parsing, replaced with the
    `github.com/migadu/go-message` fork in go.mod (currently identical to
    upstream; pinned for org ownership). Note: `go get -u` does not update
    replaced modules - bump the fork pins in go.mod manually.
  - `emersion/go-msgauth` - SPF/DKIM/DMARC validation
  - `hashicorp/memberlist` - Distributed cluster coordination
  - `aws/aws-sdk-go-v2` - S3 client (certs and stats sync)
  - `prometheus/client_golang` - Metrics
  - `github.com/migadu/passwd` - password hash verification, shared with
    rcptd/rcptctl and calserver.
  - `github.com/migadu/emailutil` - `IsValidEmail`, the recipient rule
    mailqueuer's ingest applies, imported so the RCPT TO check cannot drift
    from it. **mailqueuer tracks `../emailutil` by `replace`; Mizu pins a
    commit.** A stricter `IsValidEmail` deployed in mailqueuer before the pin
    is bumped means whatever it newly rejects gets 250 at RCPT and a 553
    bounce at DATA — after any earlier recipients of the same message were
    delivered — so bump the pin here in the same change.
  - Both are private repos required by pseudo-version with no `replace`
    (they replaced the former single `shared` module). Fetching them needs
    `GOPRIVATE=github.com/migadu` and git credentials for github.com/migadu.

## Version Information

Build-time version injection via linker flags in Makefile:
- `VERSION`, `COMMIT`, `DATE` variables set in both `cmd/mizu-server/main.go` and `cmd/mizu-admin/main.go`
- Access via: `./mizu-server --version` or `./mizu-admin --version`
