# Security audit — fix list

Audit of 2026-11-19 on branch `cluster-rejoin`. Every item below was checked
against the code. "Reproduced" means a reviewer ran a throwaway test that
showed the behaviour; the rest are confirmed by reading only.

Workflow per item: add a failing test, build the fix, see the test pass.
A ticked box means the fix and its test are in the working tree (uncommitted);
"→" lines say what was done. Every new test is named `TestAudit_*` (plus
`TestClient_Check_ControlBytesInEnvelopeDoNotAbortScan`) and was seen failing
before its fix.

## A. Live in the deployed configuration

- [x] **A1 (high) rspamd skipped by a control byte in EHLO.**
  `validateHeloHostname` (`pkg/smtp/server.go:963`) rejects only space, tab,
  CR, LF, NUL; HELO becomes an HTTP header in `pkg/spamcheck/rspamd.go:309`;
  Go refuses to send the request and `server.go:1861` fails open. Reproduced.
  Fix: reject any non-printable / non-ASCII byte in HELO regardless of the
  `helo_validation` toggle, and make the rspamd client drop characters that
  are illegal in a header value so no envelope value can abort the request.
  → Fixed: `rejectHeloControlBytes` runs on every server type; `headerValue` in the rspamd client. Tests: `pkg/smtp/helo_audit_test.go`, `pkg/spamcheck/rspamd_audit_test.go`. The spam check still fails open on a genuine rspamd error, by design.
- [x] **A2 (high) wrong passwords are not counted by the auth rate limiter.**
  `pkg/smtp/auth_session.go:131` records only when `err == nil`; a wrong
  password is an error (`pkg/smtp/auth.go:156`, `:198`). Reproduced.
  Fix: typed "credential rejected" error; record it as a failure, keep 454.
  → Fixed: `ErrCredentialRejected` sentinel, recorded as a failure in `auth_session.go`. Tests: `pkg/smtp/auth_audit_test.go`.
- [ ] **A3 (high) health/admin API unauthenticated when `health.username` is
  empty.** `cmd/mizu-server/main.go:792`, `pkg/health/server.go:189`; all
  three inventory groups set `username: ""`. Same rule on the metrics
  listener (`main.go:843`). **Needs a decision** (see "Open questions").
- [x] **A4 (high in Mizu; downstream unverified) sender authorization bypass
  via quoted local-part.** `ResolveSender` runs `extractEmail` on the envelope
  path (`pkg/smtp/auth.go:378`, `:581`), so
  `MAIL FROM:<"<a@attacker.com>"@victim.com>` is authorized as
  `a@attacker.com` while `s.from` keeps `victim.com`. Reproduced.
  Fix: authorize the exact envelope address; reject envelope senders
  containing `<`, `>` or more than one `@`.
  → Fixed: `normalizeEnvelopeSender` + `isPlainEnvelopeAddress` in `ResolveSender`. Test: `TestAudit_ResolveSenderAuthorizesTheWholeEnvelopeAddress`. An existing test case that expected `Support <login>` to be unwrapped as an envelope was changed to expect refusal. Downstream question still open.
- [x] **A5 (medium) IPv6 client address truncated before auth rate limiting.**
  `pkg/smtp/auth_session.go:83-86` strips after the last `:` although
  `s.remoteAddr` is already a bare IP. Reproduced. Fix: use `s.remoteAddr`.
  → Fixed. Test: `TestAudit_IPv6RemoteAddrIsNotTruncatedForAuth`.
- [ ] **A6 (medium) credentials cache can be filled to lock senders out.**
  Raw-username key, written on wrong passwords, capped with "refuse to grow"
  (`pkg/smtp/auth.go:627`); `ResolveSender` rejects with a permanent 550 on a
  cache miss (`auth.go:368`), which also hits any session still sending five
  minutes after AUTH. Fix: lowercase the key; refetch on a miss; return a
  temporary failure when the backend cannot be reached.
  → Partly fixed: cache key lowercased, `ResolveSender` refetches on a miss. Tests: `TestAudit_CredCacheKeyIsCaseInsensitive`, `TestAudit_ResolveSenderRefetchesOnCredCacheMiss`. **Still open:** a backend error during that refetch is still a permanent 550, because `ResolveSender` returns `(string, bool)` and cannot say "temporary".
- [x] **A7 (medium) connection reaper frees slots of live connections.**
  `pkg/smtp/connection_tracker.go:183-189` decrements without closing the
  socket; `Release` decrements again. Reproduced.
  → Fixed: slots are `ConnLease`s (`ConnectionTracker.Acquire`); sessions hold their lease, so releasing a reaped slot is a no-op, and the address-keyed API (`TryAcquire`/`Release(addr)` on `ConnectionTracker` and `DistributedTracker`) was removed, so a slot can only be given back by the lease that owns it. Tests: `pkg/smtp/connection_lease_audit_test.go`. The reaper still frees session slots of connections that are open; the socket-level bound is now A8.
- [x] **A8 (medium) connection and rate limits only apply after EHLO.**
  The tracker is reached from `Backend.NewSession`, which the go-smtp fork
  calls from `handleGreet` (`conn.go:410`); `Server.MaxConnections` is never
  set (`cmd/mizu-server/main.go:1349-1355`). NOOP/VRFY work without a session
  and re-arm the read timeout. Fix needs a pre-greeting hook (listener
  wrapper) so the tracker counts at accept.
  → Fixed: `AcceptLimiter` (`pkg/smtp/accept_limiter.go`) counts sockets at accept with `max_connections` / `max_connections_per_ip`, wired in `runSMTPServerInstance` below PROXY protocol and TLS; trusted proxies are exempt from the per-IP count. Over-limit sockets are closed without a reply. Tests: `pkg/smtp/accept_limiter_test.go`.
  → PR #29 review (2026-12-05): counting was not bounding. A slot is given back only when its socket closes, and nothing closed a socket that kept sending NOOP (go-smtp v1.0.3 answers NOOP and VRFY itself, and RSET with no more than a call to `Session.Reset`, which cannot refuse, and re-arms `timeout_seconds` for each): before a greeting nothing applied, nor after a refused one, and after an accepted one only Mizu's session deadline, which its callbacks check and NOOP never reaches. One host could hold every slot for good, and every other client was closed at accept. A socket on which no session opens is now closed after `PreSessionTimeout` (10 min; `NewSession` ends the bound through `openSessionOn`, after every refusal, so a refused greeting leaves it running; such closes are counted and logged at most once a second), and the session deadline is handed to go-smtp (`Conn.SetSessionDeadline`), which checks it before every command. That ends a client whose commands start no message body (NOOP, VRFY, RSET, MAIL, RCPT, a repeated greeting); one that goes quiet is ended sooner, by `timeout_seconds`, and a trickled body by `DataPhaseBudget` (DATA) or the session deadline (a BDAT transfer). It does not end every client that delivers nothing: see the open item below. Tests: `TestAudit_NOOPsWithoutAGreetingAreCutAtThePreSessionBound`, `TestAudit_RefusedGreetingLeavesThePreSessionBoundRunning`, `TestAudit_NOOPsCannotKeepASessionPastItsDeadline` (also after MAIL, RCPT, RSET and VRFY), `TestAudit_STARTTLSKeepsTheSessionDeadline`, `TestAudit_PreSessionClosesAreLoggedAtMostOnceASecond`; guards (pass before the fix): `TestAudit_PreSessionBoundEndsWhenTheSessionOpens`, `TestAudit_DeliveriesKeepTheSessionPastItsFirstDeadline`; written with the fix: `TestAudit_PreSessionBoundAndAnOpenedSessionExcludeEachOther`, `TestAudit_PreSessionBoundFiringDuringTheGreetingOpensNoSession`.
  - [ ] **Still open (PR #29 review, 2026-12-05):** a client whose transactions are refused or fail can hold a session, and its accept slot, by starting one more often than every `DataPhaseBudget` (10 min). `Data` reserves that much of the session deadline (`ensureSessionBudget`) before it reads the body, at every DATA and at the first chunk of every BDAT transfer, whether the message is then delivered or not, and go-smtp enforces the deadline as moved. No time bound ends such a client; only the MAIL/RCPT rate limits and `max_connections_per_ip` bound it. The latter only at accept: a trusted PROXY-protocol peer is exempt from the per-IP count there, and the session-level per-IP slot is given back after `max_connection_duration` while the session goes on (A7), so behind a PROXY-protocol balancer it only limits how fast one host adds such sessions. With the example config (no rate limit, `max_connections_per_ip = 0`) one host can hold every slot with about one refused message per connection every 9 minutes. The reservation predates the review; it now reaches go-smtp. Candidate fix, for the owner to decide: no second reservation without a delivery in between. Pinned by `TestAudit_UndeliveredMessagesStillReserveTheDataBudget`, whose first half the fix turns around.
- [x] **A9 (medium-low) TO / TO_DOMAIN rate-limit key is always the first
  recipient.** `pkg/smtp/rate_limiter.go:312`; the candidate recipient is
  appended last. Reproduced. Fix: key on the recipient being added.
  → Fixed: `Session.Rcpt` passes only the candidate recipient. Test: `pkg/smtp/rate_limit_audit_test.go`.
- [x] **A10 (low-medium) sender whitelist matched on the unverified MAIL
  FROM.** `pkg/smtp/rate_limiter.go:214` exempts every dimension, including
  IP, for a forged whitelisted sender on port 25. Applies only where
  `whitelisted_domains` / `whitelisted_senders` are set on a relay server.
  → Fixed: an unauthenticated whitelisted sender lifts only the dimensions with a FROM or FROM_DOMAIN key (composite ones such as IP+FROM included, until the correction below); an authenticated one is still exempt from all those checked at MAIL FROM and RCPT TO (a `connections` dimension, charged at the greeting before any MAIL FROM, is never lifted by a sender match). Test: `TestAudit_ForgedWhitelistedSenderDoesNotBypassIPLimit`. **Behaviour change** for relay servers: a whitelisted sender domain is now subject to IP and recipient limits; use `whitelisted_ips` for hosts that must bypass those. Two existing tests were adapted.
  → Corrected 2026-12-05 (PR #29 review): the fix lifted every dimension with a FROM or FROM_DOMAIN key, composite ones included, so a client that typed a whitelisted address in MAIL FROM was not limited by `keys = ["IP", "FROM"]` (mail as that address from one host) or `["FROM", "TO"]` (mail as that address to one recipient), and the docs had come to state that as the rule. Now an unauthenticated whitelisted sender lifts only the dimensions keyed on the sender alone (every key FROM or FROM_DOMAIN); one that also has an IP, TO or TO_DOMAIN key applies. Authenticated sessions and `whitelisted_ips` are unchanged. **Behaviour change** for relay servers that configure such a dimension next to a sender whitelist. Tests: `TestAudit_UnverifiedWhitelistedSenderLiftsOnlySenderOnlyDimensions` (its composite cases failed before the correction, the others are guards) and `TestAudit_WhitelistedSenderInASessionIsLiftedOnlyWhenLoggedIn` (its unauthenticated cases failed before, the logged-in ones are guards); `TestAudit_WhitelistedSenderNeverLiftsAConnectionsDimension` and `TestAudit_WhitelistedIPLiftsEveryDimension` are guards that passed before and after. Only comments of the existing whitelist tests changed.
- [ ] **A11 (low-medium) per-IP limits key IPv6 on the /128.**
  `connection_tracker.go:254`, `rate_limiter.go:292`, and reputation in
  `pkg/stats`. The auth tiers bucket by /64 (`bucketIP`); these do not.
  → Tried and reverted (2026-12-04). Keyed by the /64 (review of round 2, below), connection and rate limits pooled every host a large sender runs inside one /64 (Gmail's outbound hosts share one): at `max_connections_per_ip = 10` the eleventh socket from any of them was closed at accept, and an IP rate-limit dimension was shared by all of them, deferring legitimate mail. They count the exact address again (`canonicalIP`; a 4-in-6 address counts as its IPv4 address); a host rotating through its /64 gets a budget per address, and only `max_connections` bounds how many connections it holds. Tests: `TestAudit_*CountsEachIPv6Address` (`pkg/smtp/ipv6_peer_key_test.go`); their "4-in-6 is the IPv4 peer" subtests are guards that pass before and after the fix (`bucketIP` already unmapped 4-in-6). `TestAudit_CanonicalIP` (`pkg/smtp/canonical_ip_test.go`; written with the fix, not seen failing first, since the function is new). The auth tiers keep the /64: `TestAudit_AuthLimiterStillPoolsOneIPv6Prefix` (a guard: passes before and after the fix), `TestIPv6MemberBucketing`. During a rolling upgrade from a /64 build, IPv6 counts gossiped by old and new nodes do not combine. **Still open:** a separate, larger per-/64 limit, if one is ever wanted.
- [x] **A12 (low-medium) reputation `whitelist_hosts` trusts an unconfirmed
  PTR.** `pkg/smtp/server.go:568` takes `names[0]` with no forward lookup;
  `server.go:599` suffix-matches it. Applies where `whitelist_hosts` is set.
  → Fixed: `ptrWhitelisted` requires the PTR name to resolve forward to the client IP. Tests: `pkg/smtp/ptr_whitelist_audit_test.go` (written with the fix; not seen failing first, since the function is new).
- [ ] **A13 (low) usernames used as Prometheus labels and unnormalized in
  limiter keys.** `pkg/smtp/auth_rate_limiter.go:430`, `:575`. Invalid UTF-8
  in a label panics (recovered by go-smtp, connection dropped).
  → Partly fixed: `normalizeAuthUsername` (lowercase, valid UTF-8) at both limiter entry points. Test: `TestAudit_AuthRateLimiterUsernameIsCaseInsensitive`. **Still open:** username remains a metric label, so cardinality is bounded only by the limiter.
- [ ] **A14 (low) `mizu-admin auth` takes password and token as arguments.**
  `cmd/mizu-admin/auth.go:43`, `:54-58`.
- [ ] **A15 (functional) reputation sync never finds a peer file.**
  `cmd/mizu-server/main.go:467` builds `http://<peer>:8080` and
  `pkg/stats/sync.go:48` uses it as the S3 object name, while exports are
  written under the plain hostname.

## B. Dormant today, live when the feature is switched on

`arc_check` and `dmarc_check` are off in the inventory but default to on in
`roles/mizu/templates/config.toml.j2`.

- [x] **B1 (high, DoS; `arc_check`) unbounded ARC instance loop.**
  `pkg/validation/arc.go:199` loops to `maxInstance`, taken from an
  uncapped `strconv.Atoi` (`arc.go:226`), logging per iteration.
  Fix: reject instances outside 1..50 (RFC 8617).
  → Fixed: `extractInstance` collapses out-of-range values to 51 and `validateARCChain` fails the chain. Tests: `pkg/validation/arc_audit_test.go`.
- [x] **B2 (high; `dmarc_check`) unparseable From skips DMARC enforcement.**
  `pkg/validation/dmarc.go:114-131` returns policy `none` before the lookup.
  Reproduced. Fix: treat an unparseable From as a DMARC failure that is
  rejected (or at least junked) instead of passed through.
  → Fixed as **junk**, not reject (`unparseableFromResult`). Test: `TestAudit_DMARCUnparseableFromIsJunk`. Say if you want reject instead.
  → PR #29 review (2026-12-05): "unparseable" meant unparseable to net/mail's default parser, which fails the address when its display name begins with an RFC 2047 encoded word in a charset other than UTF-8, US-ASCII and ISO-8859-1 (windows-1252, iso-8859-2/15, windows-1250/1251, koi8-r, ISO-2022-JP, Shift_JIS, EUC-KR / ks_c_5601-1987, Big5, GB2312), as mail clients write one, or has more words after one, and on an unquoted name with specials (`Doe, Jane <a@b>`). Such mail was junk with SPF passing and aligned (main left it unmarked: policy `none`, no junk), and a spoof of a `p=reject` domain was only junk. From is now read by `parseFromForDMARC`: the submission header check's parser (`validation.ParseHeaderAddresses`, moved from `pkg/smtp` with its behaviour unchanged) with a stricter rule for the name. Encoded words pass through undecoded wherever they stand: dropping the name reaches only a name in front of `<`, and the decoder alone reads one in a comment after an addr-spec, a group's name, or a name with a quoted `@`, which `parseFromForDMARC` never drops. An unquoted name is dropped for its angle-addr only when it holds no `@`: RFC 5322 allows white space around an addr-spec's `@`, so `ceo @ victim.example <x@attacker.example>` is ceo@victim.example to a reader that follows the grammar (Python's legacy parser; net/mail for `ceo@ victim.example`), and dropping the name passed such a spoof on the attacker's domain. The extracted domain's policy applies; junk without a lookup is left for a From with no single domain (unparseable even with the name dropped, an unquoted name holding an `@` or a `>`, two `From` headers or two addresses as in D2). Tests: `TestAudit_DMARCFromWithAnyDisplayNameIsEvaluated`, `TestAudit_DMARCSpoofWithAnyDisplayNameGetsTheDomainsPolicy` (their comment, group and quoted-`@` forms also fail with net/mail's default decoder, which pins the decoder; the comment case of `TestValidateHeaders_AuthenticatedFromAuthorization` pins it for the submission check); `TestAudit_DMARCFromWithoutOneAgreedAddressIsStillJunk` is a guard (passes before and after). `TestAudit_DMARCUnparseableFromIsJunk` no longer lists `CEO [x] <ceo@dmarc.io>`, which is now read (the evaluated tests have it), and requires the unparseable verdict for the rest rather than junk or reject. The submission check keeps its narrower rule; see Still open.
- [x] **B3 (medium-high; `dmarc_check`) relaxed alignment matches `"" == ""`.**
  `getOrganizationalDomain` returns `""` on error (`dmarc.go:401`) for
  public-suffix and trailing-dot names. Reproduced.
  → Fixed: a domain the PSL cannot split is its own organizational domain; empty domains never align; trailing dots normalized. Tests: `pkg/validation/dmarc_audit_test.go`.
- [x] **B4 (medium; `dmarc_check`) no organizational-domain fallback, `sp=`
  never consulted.** `dmarc.go:174`; go-msgauth queries only the exact
  From domain. Reproduced.
  → Fixed: lookup falls back to the organizational domain and applies `sp=` when present. Tests: `TestAudit_DMARCFallsBackToOrganizationalDomain`, `...ExactDomainRecordWins...`. `TestCheckDMARC_NoDMARCRecord` now uses a `.invalid` domain: its old `*.example.com` name inherits example.com's real `p=reject`.
  → PR #29 review (2026-12-05): the fallback ran on every lookup error but a temporary one, and go-msgauth also errors on a `v=DMARC1` record it cannot parse (`p=quarantaine`, no `p`, an invalid `sp`, or a tag it refuses, such as `ri=0` or `pct=150`) and on a lookup that failed for good. Main read those as no record (junk when unaligned); the fallback applied the parent's policy instead, so a typo under a `p=reject` parent was `550 5.7.1`. It now runs only on `dmarc.ErrNoPolicy`, as RFC 7489 §6.6.3 step 3 says. A record the From domain publishes is judged by step 6 (`unusableDMARCRecord`, which judges an organizational domain's record the same way): without a valid `p`, or with an invalid `sp`, it is `p=none` when `rua` holds a syntactically valid URI and no DMARC processing (the no-record rule) otherwise. Tag names are case-sensitive (RFC 6376 §3.2, whose tag-value syntax §6.3 uses), so `P=reject` is no `p`. A TXT answer without a DMARC1 record is still no record, also where go-msgauth errors on a malformed `v=` record of another kind, and a record is DMARC's only when it starts with `v=` and its version is exactly `DMARC1` (§6.3; `v=dmarc1` is not). A DMARC1 record next to such a malformed record is the domain's record whatever the order of the answer (step 2 discards the other): go-msgauth stopped at the malformed record when it came first, so the domain read as having none. Its policy now applies in either order, `p=reject` included: a 550 that used to depend on the order of the answer. Of two DMARC1 records the first applies, as go-msgauth takes it. Tests: `TestAudit_DMARCUnusableRecordIsNotReplacedByTheParents` (it also pins the `rua` URI rules, the case-sensitive tag names, and that a record with a valid `p` refused for something else stays unusable whatever its `rua`), `TestAudit_DMARCRecordWithoutValidPolicyButWithReportURIIsPolicyNone`, `TestAudit_DMARCRecordReadAsPolicyNoneAlignsRelaxed`, the `permanent failure`, `DMARC1 record after a malformed one` and `two DMARC1 records after a malformed one` cases of `TestAudit_DMARCOnlyAMissingRecordFallsBackToTheOrganizationalDomain` (their record's `p=quarantine` is neither the parent's `reject` nor the `p=none` of step 6; its other cases are guards, a lower-case `v=dmarc1` among them), and `TestAudit_DMARCRecordNextToAMalformedOneAppliesInEitherOrder` (at a domain with no parent record: its `p=reject`, and for a subdomain without a record its `sp=quarantine`, and an `aspf=s` and an `adkim=s` that keep the domain's own SPF pass and DKIM signature from aligning; each read as no record when the malformed record came first). **Still open:** go-msgauth refuses some records whose `p` and `sp` are valid, and those are no DMARC processing, as on main, where RFC 7489 applies `p`. One kind has a tag go-msgauth refuses (`ri=0`, which RFC 7489's ABNF allows; `pct=150`, outside §6.3's 0-100; `adkim=relaxed`; a piece without `=`). The other has an upper-case policy (`p=Reject`), which is a valid `p` as written (§6.4's ABNF literals ignore case) and is refused only by go-msgauth's case-sensitive parse. Applying `p` adds 550s, so both need a decision. Two DMARC1 records at one name are not discarded either (step 5): the first applies.
- [x] **B5 (medium-high, DoS; `dmarc_check`) unbounded DKIM signatures and
  unbounded DNS cache.** `dmarc.go:189` leaves `MaxVerifications` unset;
  `pkg/dns/resolver.go:169` has no size cap. Reproduced (5000 signatures →
  5001 lookups).
  → Partly fixed: `maxDKIMVerifications = 10`. Test: `TestAudit_DKIMSignatureCountIsCapped`. The DNS cache is now capped at 50,000 entries and skips answers over 16 KB (`pkg/dns/cache_audit_test.go`).
- [x] **B6 (high, availability; circuit breaker) breaker sticks in
  half-open.** A timed-out probe returns before `recordResult`
  (`pkg/poster/circuit_breaker.go:127`), never releasing its slot.
  Reproduced.
  → Fixed: `releaseProbe`. Test: `TestAudit_HalfOpenProbeTimeoutDoesNotWedgeBreaker`.
- [x] **B7 (medium; circuit breaker) 4xx responses open the breaker.**
  `Call` records any error, including `HTTPStatusError` 403/404/413
  (`pkg/poster/poster.go:219`). Also `IsRetryableError` returns false for
  `http.Client` timeouts, contradicting its own comment (`poster.go:246`).
  → Fixed: non-retryable 4xx count as "backend alive". Tests: `TestAudit_ClientErrorsDoNotOpenBreaker` and neighbours. The timeout mismatch is fixed too: a backend timeout is retried, see **B7** under "Follow-ups from the 2026-11-20 questions".
- [x] **B8 (medium; `cluster_sync_enabled`) auth-limiter events never
  broadcast.** gob bytes wrapped as `json.RawMessage`
  (`pkg/cluster/memberlist.go:326`). Reproduced.
  → Fixed: events are JSON-encoded. Test: `pkg/smtp/auth_gossip_audit_test.go`.
- [x] **B9 (high when enabled; distributed tracker / rate-limit gossip)
  oversized gossip never sent and never dropped.** Whole-state snapshots
  (`distributed_tracker.go:528`, `rate_limiter.go:386`) exceed the UDP
  budget; `Invalidates` returns false (`memberlist.go:568`). Reproduced.
  → Fixed: messages above 1024 bytes go to every member over memberlist's reliable (TCP) channel, one in flight per type and scope; smaller snapshots replace the queued one of the same kind. Tests: `pkg/cluster/broadcast_audit_test.go`.
  → PR #29 review (2026-12-04): the two paths do not keep order, so a small snapshot still queued could land after a newer large one and stand until the next tick. The envelope now names the sender and numbers snapshots (`seq`, wall-clock ns); a receiver drops a snapshot not newer than the last from that node, type and scope, and counts an older one as `stale` (a repeat of the last, a retransmission, is not counted). The stream's lock is held while its handler runs. Events are not numbered and not ordered (a receiver never drops one for its order; the sender may, see D7); older builds ignore the fields. Tests: `TestAudit_OlderSnapshotArrivingLateIsDropped`, `TestAudit_SnapshotsAreOrderedAndEventsAreNot`, `TestAudit_SnapshotSeqIsStrictlyIncreasing`, `TestAudit_NodeLeavingForgetsItsSnapshotOrder`, `TestAudit_NewerSnapshotWaitsWhileAnOlderOneIsHandled`, `TestAudit_StaleSnapshotsAreCounted`.
- [x] **B10 (medium-low; rate-limit gossip) expired windows are gossiped.**
  `rate_limiter.go:386-395` sends every `localCount > 0` without checking
  window expiry. Reproduced.
  → Fixed: `sendGossip` skips windows past their duration. Test: `TestAudit_ExpiredRateLimitWindowsAreNotGossiped`.
- [x] **B11 (low-medium) gossip handlers are one slot per message type.**
  `memberlist.go:270-282`; with several `[[server]]` blocks the last
  registration wins.
  → Fixed: `Cluster.Scoped(serverName)`; the envelope carries a `scope` and handlers are keyed by type and scope. Test: `TestAudit_GossipIsRoutedPerServerScope`. During a rolling upgrade, old and new nodes do not exchange scoped gossip. State and event delegates are scoped the same way (`ScopedCluster.SetStateDelegate`).
  → PR #29 review (2026-12-04): gossip or state for a scope this node does not handle was dropped without a word, so nodes with different `[[server]]` names silently stopped sharing. Scoping stays (every node's names come from one template); a drop is now counted (`mizu_cluster_gossip_dropped_total`) and logged the first time, then at most once every 10 min per type and scope while drops continue, with the scopes this node handles and a hint. Not before the servers are registered: a node joins inside `NewCluster`, before any server exists, so every start drops state and gossip for names that match; until main.go calls `ServersRegistered()` a drop is logged at Debug, and counted as `starting` once metrics are attached (the join's own push/pull comes before that and is not counted). A process that never calls it is warned about once, at the first drop 5 min after the start, and its servers count as registered from then on. Tests: `TestAudit_GossipForAnUnknownScopeIsLogged`, `TestAudit_StateForAnUnknownScopeIsLogged`, `TestAudit_UnknownScopeDropsAreCounted`, `TestAudit_DropsWhileServersRegisterAreNotWarnedAbout`, `TestAudit_UnknownScopeIsWarnedAboutOnceServersAreRegistered`, `TestAudit_StartEndsAtTheDeadlineWithoutServersRegistered`.
- [x] **B12 (low) `--local` skips the cluster-key check.**
  `pkg/config/config.go:173` returns before the cluster block; the cluster
  still starts and only warns (`pkg/cluster/memberlist.go:139`).
  → Fixed: `validateClusterSecretKey` runs before the local-mode return. Tests: `pkg/config/audit_test.go`.
- [x] **B13 (low; `junk.apply_action = "subject"`) `modifySubject` scans
  into the body.** `pkg/smtp/headers.go:409`. Reproduced.
  → Fixed. Tests: `pkg/smtp/headers_audit_test.go`.
- [x] **B14 (medium, suspected; `tls.provider = letsencrypt`) non-leaders
  can place ACME orders.** `pkg/tls/cluster_cache.go:60` blocks only `Put`,
  whose error autocert ignores. Not reproduced.
  → Checked 2026-12-05 (PR #29 review): fixed on main by PR #22 (merged 2026-09-30). `cluster-rejoin` was branched from an older main (0fde654) and never changed `pkg/tls`, so this audit read the TLS code from before PR #22; the merge (0845774) brought PR #22 in. The suspicion was right: non-leaders ordering and retrying is what used up Let's Encrypt's duplicate-certificate limit and let every certificate expire on 2026-09-17. The leader gate is now the ACME HTTP transport (`acmeTransport`, `pkg/tls/acme_transport.go`): a non-leader gets `ErrNotLeader` before any request leaves the node, except that a node demoted while an order is in flight may still make ACME reads (POST-as-GET) for `acmeOrderGrace` (10 min). `ClusterAwareCache` stays as a backstop: a non-leader may store a certificate, never the ACME account key or a challenge response. Tests: `TestACMETransportRefusesNonLeader`, `TestNonLeaderNeverOrdersCertificates`, `TestMaintainCertificatesNonLeaderNeverContactsCA`, `TestACMETransportNonLeaderMayReadButNotWrite`.
- [x] **B15 (medium if true) delivery 403 cached per recipient regardless
  of sender.** `pkg/smtp/server.go:2091`. Depends on whether mailqueuer's
  403 is sender-specific — check mailqueuer before changing.
  → Fixed: the "blocked" half of the delivery recipient cache is removed; a 403 is answered per delivery and never cached or gossiped. Test: `TestAudit_Delivery403DoesNotBlockOtherSenders`. Two blocked-cache tests were deleted and the rest of `recipient_cache_test.go` adapted.
## Review follow-ups (2026-11-20)

A code review of the fixes above found and fixed:

- **B11** state and event delegates were still one slot per process; now
  per scope (changes the join-time push/pull state format).
- **B4** the organizational-domain fallback ran on temporary DNS failures;
  now only when the From domain really has no record. (Not yet: it still
  ran on a record go-msgauth cannot parse and on a permanent lookup failure
  until the PR #29 review, 2026-12-05; see B4.)
- **A12** the forward-confirmation lookup now goes through the DNS cache.
- **B7** only 400, 403, 404, 413 and 422 count as "backend alive"; a 401
  or a redirect is a failure again
  (`TestAudit_NonVerdictStatusesAreBackendFailures`).
- **B9** large one-off events are no longer skipped while another send is
  in flight (`TestAudit_LargeEventsAreNotSkippedWhileAnotherIsInFlight`).
- **A7** the address-keyed `TryAcquire` / `Release(addr)` API is removed from
  both trackers; tests use leases.

Raised by the review and left for a decision:

- **A8** the accept limiter uses the session limits, so an over-limit client
  is dropped silently and never sees the 421 reply. A small headroom at
  accept would restore it.
- **B4** a made-up subdomain of a `p=none` domain is no longer junked
  (RFC 7489 behaviour; mail from the parent itself was already unmarked).
- **B15** a delivery 403 is a permanent 550 only where the recipient cache is
  enabled, temporary elsewhere (kept as deployed).
- **A7** lease release is linear in the connections of one IP.

## Still open

- **A3** inventory/firewall task (see Decisions).
- **A6** remainder: a backend error while refetching at MAIL FROM is still a
  permanent 550; `ResolveSender` would need a third "temporary" outcome.
- **A8** remainder: a client whose messages are refused or fail keeps its
  session, and its accept slot, by starting one more often than every
  `DataPhaseBudget`: each DATA, and the first chunk of each BDAT transfer,
  reserves that much of the session deadline, delivered or not. Only
  MAIL/RCPT rate limits and `max_connections_per_ip` (at accept, not for a
  trusted PROXY-protocol peer) bound it. Candidate fix, for a decision: no
  second reservation without a delivery in between.
- **A11** IPv6 /64 keying for connection limits, rate limits and reputation.
  Decided 2026-12-04: connection and rate limits count the exact address,
  because large providers send from many hosts inside one /64 and a per-/64
  `max_connections_per_ip` deferred their mail. Still a decision: a separate,
  larger per-/64 limit, if one is ever wanted (reputation is per address too).
- **A13** remainder: username as a Prometheus label (cardinality).
- **A14** `mizu-admin auth` secrets on the command line.
- **A15** reputation sync object naming (functional, not security).
- **B4** remainder (RFC 7489 record handling go-msgauth does not do): a
  record whose `p` is valid but which go-msgauth refuses is no DMARC
  processing, where RFC 7489 applies `p`. That is a record with a tag
  go-msgauth refuses (`ri=0`, which RFC 7489's ABNF allows; `pct=150`,
  outside §6.3's 0-100; `adkim=relaxed`; a piece without `=`), or with an
  upper-case policy (`p=Reject`), valid as written under §6.4 (its ABNF
  literals ignore case) and refused only by go-msgauth's case-sensitive
  parse. More 550s either way, so a decision. Two DMARC1 records at one
  name should mean none (§6.6.3 step 5).
- **Header From (submission)**, raised by the PR #29 review of B2:
  `validation.ParseHeaderAddresses` drops an unquoted name for its
  angle-addr unless a token has text on both sides of an `@`, so
  `ceo@ big.example <me@mine.example>` is authorized as me@mine.example
  although net/mail itself reads the name as ceo@big.example. DMARC already
  refuses any `@` in such a name. Refusing it in the submission check too
  answers 5.6.0 where that check authorizes today, so it needs a decision.

## Decisions (2026-11-20)

- **A3:** the server keeps starting without health credentials. It now logs
  a startup warning when `health.username` is empty. Closing the hole is an
  inventory/firewall task: set `health.username` + password for the three
  groups, or confirm 8080 is not reachable from outside.
- **B2:** junk, not reject. Done.
- **B15:** mailqueuer's `/ingest` never returns 403 or 404 (it answers 405,
  408, 415, 422 and 5xx), and all three inventory groups deliver to it, so
  the delivery-side recipient cache never fires today. The sender-specific
  403 lives in recipient validation, which is not negatively cached. The
  cache is therefore dormant, but wrong by construction for any backend
  whose 403 means "this sender is blocked": it would bounce every other
  sender for the TTL and gossip that cluster-wide. Proposed: remove the
  "blocked" half of the cache (keep "not found", which is sender-independent).
  Awaiting a go-ahead because it changes the gossip snapshot and removes
  existing tests.

## Open questions

- **A4:** what do mailqueuer and Strela do with
  `<a@attacker.com>@victim.com` as the envelope sender? (Mizu now refuses
  it, so this only matters for judging past exposure.)

## Round 2 (2026-11-20)

Second bug hunt, four reviewers by slice. Nothing here is fixed yet.
"read" = I read the code and agree; "test" = the reviewer reproduced it with a
throwaway test; "trace" = reviewer's code trace only, not re-checked.

### C — live in the deployed config

- [x] **C1** One successful login wipes the per-IP auth failure count
  (`auth_rate_limiter.go` `recordSuccess`). 9 guesses + own login, repeat:
  credential stuffing from one IP is unlimited. (read, test)
  → success now subtracts only that username's own failures from the IP count (`forgiveIPFailures`, per-IP `perUser` map capped at 64). Tests: `TestAudit_SuccessDoesNotForgiveGuessesAtOtherAccounts`, `TestAudit_SuccessForgivesTheUsersOwnFailures`.
- [x] **C2** Newline-heavy body allocates ~50x message size: `detectMailLoop`,
  `fixMissingHeaders`, `modifySubject`, `rewriteFromHeader` `strings.Split`
  the whole message (`headers.go:358,403,459,565`). Scan the header block
  only. (read, test)
  → `splitHeaderLines` splits the header block only; 368 MiB → under 24 MiB for a 4 MiB message. Tests: `TestAudit_HeaderHelpers*`. Left: a message with no blank line at all is still split whole.
- [x] **C3** DATA read error (stall > 3 min, session deadline) is returned raw
  → go-smtp sends permanent 554 with the socket error text; the rest of the
  body may then be parsed as commands (`server.go:1688`). Return 4xx and close.
  (read for the 554; desync is trace)
  → non-SMTP read errors → `421 4.4.2` and the connection is closed; 552 and BDAT `ErrDataReset` pass through. Tests: `TestAudit_BodyRead*`.
  → PR #29 review (2026-12-05): under go-smtp v1.0.3 none of this held. It re-arms the read deadline before every content read, with `ReadTimeout` (`timeout_seconds`) since Mizu set no `DataReadTimeout`: a stall got `timeout_seconds` instead of 3 min, and the session-deadline ceiling of the rolling reader was gone, so a body trickled a byte at a time had no limit. And the session closed the socket before returning its 421, so the client never saw it. `smtp.ApplyTimeouts`, which every server gets from `newSMTPServer` (`cmd/mizu-server`), now gives go-smtp `DataReadTimeout = DataBlockTimeout` (each wait) and `DataTimeout = DataPhaseBudget` (a whole DATA body, a BDAT chunk), the session deadline caps both (`Conn.SetSessionDeadline`), and the rolling reader is gone. The 421 (a DATA body's; a BDAT chunk that cannot be read gets go-smtp's own, `handleBdat`) is returned without closing anything: go-smtp writes it and then closes the connection itself (v1.0.3 also answers a failed body read with its own 421, not 554). Tests: `TestAudit_StallInTheBodyGetsTheDataBlockTimeout`, `TestAudit_TrickledBodyIsCutAtTheDataPhaseBudget`, `TestAudit_ChunkedTransferIsCutAtTheSessionDeadline`, `TestAudit_ApplyTimeoutsHandsGoSMTPTheBodyBudgets`, `TestNewSMTPServerHandsGoSMTPTheTimeouts` (the wiring); guards: `TestAudit_DataGetsItsBudgetNearTheSessionDeadline`, for DATA and for BDAT, and `TestAudit_StallBeforeTheFirstBDATChunkIsCutAtTheDataBlockTimeout`. For BDAT, go-smtp runs `Data` on its own goroutine and may already be waiting for the first chunk with the session deadline as it stood before the reservation, a wait it does not re-arm until bytes arrive: `readMessageData`'s socket deadline (`DataBlockTimeout`) carries the reservation to that wait, and its value alone bounds it: neither `DataPhaseBudget` nor the session deadline reaches that wait. The reservation reaches a wait armed from the old deadline only if that socket deadline lands after go-smtp's and before the old deadline passes. go-smtp's arming reads the session deadline under its lock and sets the socket's after unlocking, so two windows remain there: if the reservation and `readMessageData`'s deadline both land between those two steps, go-smtp overwrites it, and a first chunk arriving after the old deadline gets 421 4.4.2; if the old deadline passes before `readMessageData`'s lands, the wait has already failed, and the client gets 421 4.4.2 unless its chunk arrived first. Both only touch a BDAT transfer started near the session deadline (the first, less than `DataBlockTimeout` before it; the second, within moments of it), and the failure is temporary; a DATA body has neither, as `Data` runs before any of it is read. `TestAudit_BodyReadErrorIsTemporaryAndClosesTheConnection` became `...AndLeavesTheCloseToGoSMTP`: it now requires the socket to stay open for go-smtp's reply.
- [x] **C4** rspamd reply > 1 MiB is truncated, fails to parse, fails open
  (`rspamd.go:365`). Whether a sender can force such a reply on the deployed
  rspamd is unverified. (read, test)
  → cap raised to 64 MiB with an explicit error past it; logs and errors carry a 2 KB excerpt. Test: `TestAudit_LargeRspamdReplyKeepsItsVerdict`. An rspamd error or timeout still fails open (by design).
- [x] **C5** `CheckRateLimit` charges earlier dimensions before a later one
  refuses, no rollback: a blocked client can exhaust a victim's TO/FROM budget.
  (read, test)
  → check-all-then-charge under one lock. Test: `TestAudit_RefusedRequestChargesNothing`.
- [x] **C6** Every dimension is charged at EHLO, MAIL and each RCPT: 50
  recipients cost an IP dimension 52. Needs a decision on intended semantics.
  (trace)
  → decided 2026-11-20: each dimension is charged once, at its own stage (`RateLimitStage`, `stageForKeys`): IP alone = connections (EHLO), FROM/FROM_DOMAIN/AUTHENTICATED_USER = messages (MAIL), TO/TO_DOMAIN = recipients (RCPT). **Existing limits become looser for IP and sender dimensions** - review configured values. Test: `TestAudit_DimensionIsChargedOnceAtItsOwnStage`; five existing tests adapted.
  → Revised 2026-12-04 (PR #29 review): charged per greeting, an IP-only dimension let one connection send any number of messages to any number of recipients (the example's `per-ip`, 100 per 60 s, saw one unit), and messages or recipients per IP could not be expressed. A dimension now takes `unit = "connections" | "messages" | "recipients"` (`RateLimitDimension.EffectiveUnit`, `stageForUnit`); omitted, it is recipients for TO/TO_DOMAIN keys and messages otherwise, so **IP alone now counts messages, not connections**. A different unit, not a stricter limit: it bounds message volume, which 2026-11-20 did not, but it no longer limits connection rate (a connection that greets and quits, or whose MAIL FROM is refused before the rate-limit check, costs nothing), it refuses an over-limit IP at MAIL FROM (after `NewSession`'s DNSBL / rDNS and MAIL FROM's sender validation, SPF and MX lookups) instead of at EHLO, and a one-message STARTTLS connection costs 1 instead of 2. Only a client sending more than 2 messages per STARTTLS connection, or more than 1 per plaintext one, reaches the same number sooner. **Review configured IP-only limits**: a connection throttle needs a dimension of its own with `unit = "connections"`, which keeps the 2026-11-20 meaning (charged in `NewSession`, so the EHLO after STARTTLS counts again), except that a repeated greeting on one connection keeps its session and is no longer charged (`TestAudit_ConnectionsUnitIsChargedPerSessionNotPerGreeting`). Validation refuses an unknown unit, `connections` with a key other than IP, `messages` with TO/TO_DOMAIN, a name used twice (case-insensitive: windows are kept under the name, so a copied block counted into the other's windows) and a negative `window_seconds`; an omitted one is now the documented 60 (`EffectiveWindowSeconds`), not a zero window that never limited anything. Refusals at MAIL FROM and RCPT TO are now counted in `mizu_smtp_messages_rejected_total{reason="rate_limit"}` as `NewSession`'s are: only `NewSession` counted before, so an IP limit refused at MAIL FROM would have dropped out of that series and sender and recipient dimensions were never in it; where those are configured it now runs higher. No inventory group configures a dimension today. Tests: `TestAudit_RateLimitUnitSelectsTheStage`, `TestAudit_RateLimitUnitOnTheWire`, `TestAudit_IPDimensionAtMailAndRcptIsKeyedOnTheAddress`, `TestAudit_RateLimitUnitMustFitTheKeys`, `TestAudit_RateLimitDimensionNamesMustBeUnique`, `TestAudit_RateLimitWindowSecondsMustNotBeNegative`, `TestAudit_RateLimitWindowDefaultsToAMinute`, `TestAudit_RateLimitRefusalsAreCountedAtEveryStage`, and an IP subtest in `TestAudit_ForgedWhitelistedSenderDoesNotBypassIPLimit` (A10 now matters for IP dimensions); `TestAudit_DimensionIsChargedOnceAtItsOwnStage` and seven other tests adapted to the new default.
- [x] **C7** Two-`@` addresses skip FROM_DOMAIN / TO_DOMAIN (`extractDomain`);
  no trailing-dot normalisation. (read, test)
  → `extractDomain` uses the last `@` and trims a trailing dot. Test: `TestAudit_DomainDimensionsCannotBeSidestepped`.
- [x] **C8** Rate-limit windows that were ever hit are never freed by
  `cleanup()` (`localCount` only reset lazily). (read, test)
  → cleanup also removes expired windows. Test: `TestAudit_ExpiredWindowsAreCleanedUp`.
- [ ] **C9** Multi-recipient delivery is not atomic: failure on recipient N
  → 451/550 for all, earlier recipients get duplicates on retry (trace ID
  rotates, so mailqueuer cannot dedupe) or a false bounce. Needs a design
  decision (one POST per message? stable idempotency key?). (trace)
  → checked mailqueuer 2026-11-20: `/ingest` accepts a comma-separated
  `X-Mail-To`, publishes per recipient, and already suppresses repeats on
  `(from, Message-ID, recipient)` for 15 min (in memory, per instance) - so a
  sender retry inside 15 min is deduplicated today. Left open: retries after
  15 min or after a mailqueuer restart, and the false bounce. Proposal: one
  POST with all recipients (not started - changes the delivery contract).
- [x] **C10** Each connection keeps its largest `mailData` capacity until it
  closes (32 MiB after one 25 MiB message). (test)
  → the buffer is local to `readMessageData`; the session field is gone. Test: `TestAudit_SessionDoesNotRetainTheMessageBuffer`.
- [x] **C11** Validation cache keys `ip:ptr:helo:from:to` are ambiguous (`:`
  allowed in HELO and local parts) — recipient/sender validator. (test)
  → fields are `%q`-quoted in both validators. Tests: `TestAudit_CacheKeyIsUnambiguous` (recipient, sender).
- [ ] **C12** BDAT: `Session.Data` runs on its own goroutine and races
  `Session.Reset` on a pipelined RSET. (test with -race)
  → partly: `mailData` is no longer shared, so the buffer race is gone. `Reset` still writes other session fields while a BDAT `Data` goroutine may be reading them - open.
- [x] **C13** Control bytes in MAIL FROM / RCPT TO reach HTTP headers in
  poster; Go refuses the request → that message gets 451 forever. With the
  breaker enabled (off in inventory) five such messages open it for everyone.
  Reject control bytes at MAIL/RCPT. (test)
  → `rejectEnvelopeControlBytes` at the top of `Mail` and `Rcpt` (553 5.1.3). Test: `TestAudit_ControlBytesInEnvelopeAreRefused`.
- [x] **C14** Circuit breaker never counts `http.Client` timeouts (they match
  `context.DeadlineExceeded`), so it never opens on a hung backend. Predates
  round 1; only skip when the caller's ctx is done. Breaker off in inventory.
  (read, test)
  → `Call(ctx, fn)`: accounting is skipped only when the caller's own ctx has ended; a client timeout counts as a failure. Tests: `TestAudit_BackendTimeoutOpensBreaker`, `TestAudit_CallerCancellationDoesNotOpenBreaker`; the B6 probe test now uses a cancelled caller ctx.
- [x] **C15** Re-EHLO after AUTH locks the session out (fork keeps `didAuth`).
  Fails closed. (trace)
  → the fork had already fixed this (a greeting after AUTH keeps the session);
  Mizu was pinned 106 commits behind. Pin bumped to `v0.24.0-migadu.3`. Test:
  `TestAudit_ReEHLOAfterAuthDoesNotLockTheSessionOut` (wire-level, red on the
  old pin). Needs a soak before deploy: 106 fork commits came with it.
- [ ] **C16** `validation.allow_null_sender`, `dkim_check`,
  `dns.cache_negative_ttl` are read nowhere. (read)
- [x] **C17** `mizu-admin flush-cache` always 501 — flusher never wired. (trace)
  → `AddCacheFlusher`, registered per server next to the checker; a flush reaches every distributed tracker. Test: `TestAudit_FlushCacheReachesEveryRegisteredFlusher`. Only servers with `distributed.enabled` have a flusher, so the deployed config still answers 501.
- [x] **C18** Health server mutated after `Start()` (checkers, unblocker, cert
  renewer) — startup race; `SetACMEHandler` after Start is a dead call. (trace)
  → registrations are guarded by a lock and handlers work on a snapshot; the ACME route is always registered and serves whatever handler is set later. `SetCacheFlusher` / `SetIPUnblocker` replaced by `Add*`. Tests: `TestAudit_RegistrationAfterStartIsSafe` (-race), `TestAudit_ACMEHandlerSetAfterStartIsServed`.
- [ ] **C19** Config: `half_open_max_calls = -1` wedges the breaker;
  `health.password = "${HEALTH_PASSWORD}"` unset → empty password accepted;
  `${VAR}` not expanded for `metrics.password` / letsencrypt S3 secret;
  negative `dns.timeout_seconds` makes MX checks pass. (trace)
  → partly: negative breaker values and negative `dns.timeout_seconds` fail validation (`validateNonNegative`, test `TestAudit_NegativeTimeoutsAndThresholdsAreRejected`). Open: unset `${HEALTH_PASSWORD}` → empty password; `${VAR}` not expanded for `metrics.password` / letsencrypt S3 secret.

### D — dormant in the deployed config

- [x] **D1** AUTH accepted mid-transaction: MAIL FROM (unauthenticated) then
  AUTH skips `allowed_from`. Needs `auth.enabled` with `required=false`.
  (read, wire test)
  → AUTH returns 503 5.5.1 once MAIL FROM is accepted. Test: `TestAudit_AuthIsRefusedDuringMailTransaction`.
- [x] **D2** DMARC evaluates only the first From address; duplicate From
  headers / multi-address From pass on the attacker's domain. `dmarc_check`.
  (read, test)
  → more than one From header, or more than one address in it, is junk (same verdict as an unparseable From). Test: `TestAudit_DMARCMultipleFromIsJunk`.
- [x] **D3** SPF adapter passes NXDOMAIN through as an error → TempError →
  `none` for `exists:` / dangling `a:` `mx:` records. `spf_check`. (test)
  → `notFoundIsEmpty` in the SPF adapter; SERVFAIL/timeouts stay errors. Tests: `TestAudit_SPFNotFoundIsAnEmptyAnswerNotAnError`, `TestAudit_SPFServerFailureStaysAnError`. Noticed, not changed: `CheckSPF` passes an empty HELO to the library (`%{h}` macro) and runs on `context.Background()`.
- [x] **D4** DKIM signature with `t=` 1 s in the future is discarded; no skew
  allowance. (trace)
  → 5 min allowance (`MaxDKIMClockSkew`, `dkimTimestampProblem`). Test: `TestAudit_DKIMTimestampAllowsClockSkew`.
- [ ] **D5** DNS cache bound is ~800 MB (50k × 16 KB); no negative caching;
  case-sensitive keys; ARC/DNSBL/HELO lookups bypass it. (trace)
- [ ] **D6** ARC: `cv=` never read and `h=` unchecked (false pass); every
  instance's AMS required (false fail on mailing lists). Informational. (test)
- [x] **D7** Auth events pile up unbounded in memberlist's queue while peers
  are unreachable (`cluster_sync_enabled`). (test)
  → Fixed (PR #29 review, 2026-12-05). Live since B8 made events marshal: each failed AUTH queued about two events as plain broadcasts that never replaced one another, an event left the queue only after its third send (a two-node cluster drains about 8 a second), and every insert walked the whole queue under the mutex gossip and every ping wait on. A node whose peers stop answering goes on sending them queued messages, lost and uncounted: memberlist gossips to members it holds alive or suspect, and to dead ones for `GossipToTheDeadTime` (30 s) after declaring them dead, and its pings to members it holds alive carry messages too; only after that does its queue stop draining. Every queued message is now a memberlist `NamedBroadcast`: a snapshot named by type and scope, an event by type, scope and subject (`eventSubject`: event type + IP, subnet or username), and a newer one replaces the queued one of its name through memberlist's map. Only an event of the same type replaces another: a FAILURE_COUNT carries no block, a BLOCK_IP no delay. The queue is capped at 1024 messages and refuses lower priorities first: a new event is refused once the queue holds its priority's share (`eventPriority`: USERNAME_* events, which only feed peers' statistics, at half; FAILURE_COUNT at three quarters; blocks and unblocks only when it is full; an unset or unknown priority counts as low), counted as `queue_full` and warned about every 10 min. A replacement takes no room and is never refused, and what is queued stays until sent. A snapshot is never refused: its name gives it one place per type and scope, so refusing it would bound nothing and only keep connection counts and rate-limit windows from peers; the queue holds at most 1024 messages and one per snapshot type and scope. Blocks and unblocks stay under the cap: a client with many addresses causes as many blocks, and `/api/unblock-ip` asks for no password unless health credentials are set. Not memberlist's `Prune`: it sheds the most-sent and then the shortest messages, so with nothing sent yet a flood of longer username events would push a new block or unblock out the moment it is queued. At most 32 events too large for a packet are sent over TCP at once; past that one is dropped (`send_busy`; the B9 follow-up sent every one, a goroutine each). An event about a username longer than peers accept (320 bytes) is not sent (`username_too_long`). Found on the way: memberlist's queue (v0.5.3, the same in v0.7.0) restarts its message numbers whenever it empties, and a later message with the same transmit count, length and number overwrites a queued one - routine once events replace each other, and possible before for any message once gossip had taken every queued one; a never-sent anchor message now keeps the queue from emptying. `NewCluster` queues it only once `ml` is set: memberlist answers pings from inside `Create`, and with a message queued each answer reads `ml` (`NumNodes`) unlocked. `cluster_sync_enabled` is off unless set: its comment promised a default of true with the cluster enabled, which nothing applied. Tests: `TestAudit_EventsAboutOneSubjectTakeOneQueueEntry`, `TestAudit_QueuedEventsAreNotLostToReusedNumbers`, `TestAudit_GossipQueueIsCappedAndRefusalsAreCounted`, `TestAudit_GossipQueueRefusesLowerPrioritiesFirst`, `TestAudit_UnsetOrUnknownPriorityIsLow`, `TestAudit_SnapshotsAreQueuedWhenTheQueueIsFull`, `TestAudit_QueuedMessagesAreNamed`, `TestAudit_LargeEventSendsAreBounded`, `TestAudit_PingsWhileANodeStartsDoNotRace` (race detector), `TestAudit_GossipAndSendersTakeTurnsOnTheQueue` (race detector), `TestAudit_AuthEventSubjectIsItsTypeAndWhatItIsAbout`, `TestAudit_PeerKeepsTheBlockWhenEventsAreMerged`, `TestAudit_PeerKeepsTheLaterBlockAndTheHigherCount`, `TestAudit_BlocksAndUnblocksGetThroughAFloodOfOtherEvents`, `TestAudit_EventPriorityFollowsWhatPeersDoWithTheEvent`, `TestAudit_UsernameLongerThanPeersAcceptIsNotGossiped`, `TestAudit_PeersIgnoreAuthEventsOlderThanFiveMinutes`, `TestAudit_ClusterSyncIsOffUnlessSet`.
- [ ] **D8** Auth gossip: `FirstFailure` / `LastDelay` unsanitised, Apply paths
  ignore entry caps; one-off events reach at most 3 peers in clusters ≥ 5.
  Needs a peer with the cluster key. (test / trace)
- [ ] **D9** Rate-limit and connection gossip trust the self-declared NodeID /
  Hostname; future timestamps never pruned. (trace)
- [ ] **D10** S3 connection snapshots not scoped per server; a snapshot of any
  age counts as fresh (ghost counts from dead nodes). `distributed.enabled`.
  (read / test)
- [x] **D11** Let's Encrypt cluster: non-leaders order and discard certs in a
  retry loop (B14 mechanism); startup `SyncAllToS3` overwrites S3 with stale
  local copies and resurrects deleted certs; `renew-cert` deletes but does not
  renew; leader election has no quorum. (trace / test)
  → Checked 2026-12-05 (PR #29 review): obsolete. It describes the TLS and leader-election code the branch had (ae73e57, from before PR #22); PR #22 had replaced all four on main (see B14), and the merge (0845774) kept main's. Ordering is gated at the ACME transport (B14). There is no startup sweep (`SyncAllToS3` is gone): `SyncPendingToS3` uploads only keys marked pending (markers under `<cache_dir>/.pending`), and never over a newer certificate in S3. A key is marked when this process stores it locally because S3 is unreachable, or when S3 answers that it has no such certificate and this node holds a valid copy: that one is put back on purpose (a lost entry would otherwise take restarted nodes down for the domain), an expired one is not. So deleting a valid certificate from the bucket does not get rid of it while any node still holds a copy; `renew-cert` replaces it. `renew-cert` orders first, through a throwaway autocert instance that cannot see the current certificate, and swaps after; a failed order leaves the domain as it was. A node that has seen a peer leads only while it sees a majority of the cluster its `peers` list describes (`canLead`, `quorum()`), and stands down below that. Tests: `TestFallbackCacheSyncLeavesUnrelatedLocalFilesAlone`, `TestFallbackCacheSyncNeverOverwritesNewerS3Certificate`, `TestFallbackCacheGetSeedsS3FromLocalCopy`, `TestFallbackCacheDoesNotReseedAnExpiredCertificate`, `TestRenewCertificateOrdersAndServesNewCertificate`, `TestRenewCertificateFailedOrderChangesNothing`, `TestLeaderElection_IsolatedNodeStandsDown`, `TestPeerListDuplicatesDoNotInflateQuorum`.
- [ ] **D12** `mizu-admin tls clean` deletes every non-cert object under the
  prefix, which the role template shares with `[storage]` (stats files). (trace)
- [ ] **D13** Stats merge trusts peer files: unblock is undone, a `null` entry
  panics, no range checks, unbounded gunzip. Dormant until A15. Export
  "skip if unchanged" never skips (hash covers the timestamp); same in the
  distributed tracker export. (test)
  → partly: null entries are skipped and the decompressed size is capped at 256 MiB (`decodeStatsExport`). Tests: `TestAudit_StatsMergeSkipsNullEntries`, `TestAudit_StatsImportBoundsDecompressedSize`. Open: unblock undone by the next merge, no range checks on merged values, export never skipping, dead `NoSuchKey` branch.
- [ ] **D14** Minor: operator `unblock-ip` leaves IP+username blocks; gossiped
  subnet block with a different prefix length never matches; auth
  `broadcastRoutine` has no stop path; tracker S3 calls use
  `context.Background()` and can hang shutdown. (trace)

  → partly: operator unblock now also lifts that address's IP+username blocks (test `TestAudit_UnblockIPAlsoLiftsItsUsernameBlocks`). Open: subnet prefix mismatch, `broadcastRoutine` stop path, tracker S3 calls on `context.Background()`.
### Follow-ups from the 2026-11-20 questions

- [x] **C20** A comma inside one `RCPT TO` address was split by mailqueuer into
  several recipients (its `X-Mail-To` is comma-separated and its address check
  allows commas), after being counted, rate-limited and validated here as one.
  → refused with 553 in `Rcpt`. Test: `TestAudit_CommaInRecipientIsRefused`.
- **C9, checked:** mailqueuer handles a multi-recipient POST correctly - its
  tests cover a retry with the same trace ID, a retry after a partial failure
  (only the missing recipients are published) and a repeated recipient. Dedup
  is in memory, and Mizu posts to `localhost:4444`, so one instance per host:
  it is lost only on a mailqueuer restart. One POST for all recipients is safe
  to build; not started.
- **A3, checked:** the health API is *not* WireGuard-only. It listens on
  `:8080` (all interfaces), and pf allows it on the public addresses from the
  prometheus hosts and from the other hosts of the same mizu group, besides
  fernrohr over WireGuard (wg interfaces are unfiltered: `set skip`). Not open
  to the internet (`block log all`), but any host in those groups can call
  `unblock-ip` / `renew-cert` without credentials. Fix is in the inventory /
  firewall role, not here: bind `listen_addr` to the WireGuard address, or set
  credentials.
- [x] **B7** a backend timeout is retried inline (`IsRetryableError`:
  `DeadlineExceeded` is retryable, `Canceled` is not; the loop stops when the
  caller's own ctx has ended). Tests: `TestAudit_BackendTimeoutIsRetried`,
  `TestAudit_CallerCancellationIsNotRetried`.
- [x] **C16** `validation.allow_null_sender` removed (config struct, CLAUDE.md,
  role template, mizu_out inventory). What refuses `<>` on submission is
  `allowed_from`; pinned by `TestAudit_AuthenticatedNullSenderIsRefused`.
- [x] **C9** decided 2026-11-20: option 2. Mailqueuer stamps
  `X-Envelope-To` per recipient at delivery (`withEnvelopeTo` in its
  `internal/pipeline/processor.go`, with the recipient the message was
  ingested for; a body already carrying exactly that line is left alone, so
  it is safe next to an older Mizu). Mizu hands a message over in one POST
  with all recipients in `X-Mail-To` and strips any sender-supplied
  `X-Envelope-To` - **when `enable_envelope_to_header = false`**. The default
  (true) keeps one POST per recipient with Mizu stamping the header, so any
  backend keeps working and nothing changes until the setting is flipped. A
  404 is cached against a recipient only when the request had exactly one.
  Tests: `TestDeliver_SingleRequestForAllRecipients`,
  `TestDeliver_EnvelopeToToggle`, `TestMultipleRecipients_*`,
  `TestAudit_Delivery404IsCachedOnlyForASingleRecipient`, mailqueuer
  `TestProcessDelivery_PrependsEnvelopeToHeader`.
  Since the PR #29 review, a 404 or 403 for a POST with several recipients is
  a 451 (it names none of them), and the recipient cache is read at RCPT TO
  only, refusing that recipient alone; an address recipient validation
  accepted is not looked up (a peer can gossip a cleared entry back). Tests:
  `TestAudit_CachedUnknownRecipientIsRefusedAtRcpt`,
  `TestAudit_RecipientCacheIsNotReadAtDelivery`,
  `TestAudit_ValidatedRecipientIsNotRefusedByTheRecipientCache`,
  `TestAudit_ValidatedRecipientIsNotRefusedByAnEntryGossipedBack`,
  `TestAudit_Delivery403ForSeveralRecipientsIsTemporary`,
  `TestAudit_PerRecipientDelivery404Or403IsPermanent` (every POST of the
  default mode has one recipient, so its 404 or 403 keeps its verdict).
  **Rollout:** deploy mailqueuer, then set `enable_envelope_to_header: false`
  for the mizu groups in the inventory. Until then C9 (duplicates / false
  bounce on a partial failure) is unchanged.
  A recipient address mailqueuer would refuse is refused at RCPT with a 553,
  for that recipient alone, and a 422 that still comes back is permanent:
  both by `validRecipient` / `ErrInvalidRecipient`, which were already on
  main (PR #26, using emailutil's `IsValidEmail` directly). A parallel
  hand-copied check (`isDeliverableAddress`, 422 -> 554) and the separate
  comma check from C20 were dropped in the merge in favour of that.
  **After the rollout:** remove the setting and the per-recipient path
  (forward-only: no second delivery shape kept for compatibility).

### Review of round 2 (2026-11-20)

Code review of the uncommitted tree; fixed:

- [x] `ApplyFailureCount` (cluster sync) dropped the per-user failure map, so
  a later success forgave nothing. It now carries the map over.
- [x] Breaker: a cancelled call released a half-open probe slot even when it
  had been admitted while closed and held none. `canProceed` reports whether
  a slot was taken.
- [x] Accept limiter logs at most one refusal line per second.
- [x] `ErrTooManySignatures` no longer lands in DMARC `FailureReasons`.
- [x] Dead `connTracker` / `distTracker` parameters of `startHealthServer`
  removed.
- [x] **A11** every per-IP limit keys IPv6 on the /64 (`bucketIP`): accept
  limiter, `ConnectionTracker`, `DistributedTracker`, the rate limiter's IP
  key. Tests: `TestAudit_*KeysIPv6ByPrefix`.
  → Reverted 2026-12-04: large senders run many hosts inside one /64, which
  then shared one connection and rate budget. These four count the exact
  address again (`canonicalIP`); only the auth tiers keep the /64. The tests
  above were replaced by `TestAudit_*CountsEachIPv6Address` (see A11).
- [x] Delivery 403 is a permanent 550 on every server, not only with the
  recipient cache on. Test: `TestAudit_Delivery403IsPermanentWithoutRecipientCache`.
  For a POST with one recipient: since the PR #29 review a 403 for several is
  a 451 (C9).

Left open by the review:

- [ ] A6 remainder: a backend error on the `ResolveSender` refetch is still a
  permanent 550 at MAIL FROM. Needs a third result on
  `Authenticator.ResolveSender` (interface and every mock).
- [x] The 421 built after a body read error is never seen: the socket is
  closed first. Sending it needs a hook in the go-smtp fork.
  → go-smtp v1.0.3 closes the connection itself after a body it could not
  read to its end, once the reply is written; the session no longer closes
  the socket (see C3).
