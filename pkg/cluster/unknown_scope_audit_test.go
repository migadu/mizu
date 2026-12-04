package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"migadu/mizu/pkg/metrics"
)

// Review of PR #29, follow-up to B11 (docs/security-audit-todo.md): gossip and
// push/pull state reach only the handler or state delegate registered under
// the sender's [[server]] name. Anything for a name this node does not handle
// was dropped without a word, so nodes whose server names differed silently
// stopped sharing connection counts, rate-limit windows and auth blocks.

// The warnings an operator greps for; CLAUDE.md quotes them.
const (
	unknownScopeGossipLine = "cluster gossip for a server scope this node does not handle - dropped"
	unknownScopeStateLine  = "cluster state for a server scope this node does not handle - dropped"
)

// What a node logs, at Debug, for the same drops before its servers are
// registered.
const (
	startingGossipLine = "cluster gossip dropped - this node's servers are not registered yet"
	startingStateLine  = "cluster state dropped - this node's servers are not registered yet"
)

func TestAudit_GossipForAnUnknownScopeIsLogged(t *testing.T) {
	rec := &logRecorder{}
	c := offlineCluster(slog.New(rec))
	got := &payloads{}
	c.Scoped("mx").RegisterRateLimitHandler(got.add)
	c.Scoped("submission").RegisterAuthRateLimitHandler(got.add)

	// A peer that calls its server "smtp" where this node says "mx".
	smtp := wireMessage{Type: MessageTypeRateLimit, Scope: "smtp", Node: "node-b"}.bytes(t)
	c.NotifyMsg(smtp)
	c.NotifyMsg(smtp) // the same type and scope within the interval: no second line

	lines := rec.lines(slog.LevelWarn, unknownScopeGossipLine)
	if len(lines) != 1 {
		t.Fatalf("%d warnings for two messages to an unknown server, want 1", len(lines))
	}
	expectAttrs(t, lines[0], map[string]string{
		"type": "rate_limit", "scope": "smtp", "from": "node-b", "local_scopes": "[mx]",
	})
	expectHint(t, lines[0], "[[server]] names must match on every node of the cluster")

	// Each type and scope has its own first line.
	c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "smtps", Node: "node-b"}.bytes(t))
	// "submission" runs here, but without rate-limit gossip: the names match
	// and a setting does not.
	c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "submission", Node: "node-b"}.bytes(t))
	// No scope at all: the sender predates per-server gossip.
	c.NotifyMsg(wireMessage{Type: MessageTypeConnectionState}.bytes(t))

	lines = rec.lines(slog.LevelWarn, unknownScopeGossipLine)
	if len(lines) != 4 {
		t.Fatalf("%d warnings, want 4 (one per message type and scope): %v", len(lines), lines)
	}
	expectAttrs(t, lines[1], map[string]string{"type": "rate_limit", "scope": "smtps"})
	expectAttrs(t, lines[2], map[string]string{"type": "rate_limit", "scope": "submission"})
	expectHint(t, lines[2], "settings must match on every node of the cluster")
	expectAttrs(t, lines[3], map[string]string{"type": "connection_state", "scope": "", "local_scopes": "[]"})
	expectHint(t, lines[3], "the sender may run a build from before per-server gossip")

	if n := len(got.list()); n != 0 {
		t.Errorf("%d messages reached a handler of another scope", n)
	}
}

func TestAudit_StateForAnUnknownScopeIsLogged(t *testing.T) {
	rec := &logRecorder{}
	c := offlineCluster(slog.New(rec))
	mx := &stateRecorder{}
	c.Scoped("mx").SetStateDelegate(mx)
	c.Scoped("submission").RegisterAuthRateLimitHandler(func([]byte) {})

	state := func(scopes ...string) []byte {
		m := map[string][]byte{}
		for _, s := range scopes {
			m[s] = []byte(`{"from":"` + s + `"}`)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c.MergeRemoteState(state("mx", "smtp"), true)
	c.MergeRemoteState(state("mx", "smtp"), false) // within the interval: no second line

	if n := mx.count(); n != 2 {
		t.Errorf("mx merged %d states, want 2", n)
	}
	lines := rec.lines(slog.LevelWarn, unknownScopeStateLine)
	if len(lines) != 1 {
		t.Fatalf("%d warnings for state of an unknown server sent twice, want 1", len(lines))
	}
	expectAttrs(t, lines[0], map[string]string{"scope": "smtp", "local_scopes": "[mx]"})
	expectHint(t, lines[0], "[[server]] names must match on every node of the cluster")

	// "submission" runs here without distributed tracking, the only state there is.
	c.MergeRemoteState(state("submission"), false)
	lines = rec.lines(slog.LevelWarn, unknownScopeStateLine)
	if len(lines) != 2 {
		t.Fatalf("%d warnings, want 2", len(lines))
	}
	expectAttrs(t, lines[1], map[string]string{"scope": "submission"})
	expectHint(t, lines[1], "settings must match on every node of the cluster")

	// A peer from before per-server state sends its tracker's state as it is.
	c.MergeRemoteState([]byte(`{"hostname":"node-b","connections":{"192.0.2.1":1}}`), true)
	bad := rec.lines(slog.LevelWarn, "Failed to unmarshal remote cluster state")
	if len(bad) != 1 {
		t.Fatalf("%d warnings for unreadable state, want 1", len(bad))
	}
	expectHint(t, bad[0], "the peer may run a build from before per-server state")
}

// Every drop is counted, not only the ones that are logged.
func TestAudit_UnknownScopeDropsAreCounted(t *testing.T) {
	m := newTestMetrics("cluster_unknown_scope")
	c := offlineCluster(nil)
	c.SetMetrics(m)
	c.Scoped("mx").RegisterRateLimitHandler(func([]byte) {})
	c.Scoped("mx").SetStateDelegate(&stateRecorder{})

	for range 3 {
		c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "smtp", Node: "node-b"}.bytes(t))
	}
	c.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "mx", Node: "node-b"}.bytes(t)) // delivered
	state, err := json.Marshal(map[string][]byte{"mx": []byte(`{}`), "smtp": []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	c.MergeRemoteState(state, false)

	dropped := func(kind string) float64 {
		return testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues(kind, "unknown_scope"))
	}
	if got := dropped("rate_limit"); got != 3 {
		t.Errorf("rate_limit drops counted %v, want 3", got)
	}
	if got := dropped("state"); got != 1 {
		t.Errorf("state drops counted %v, want 1", got)
	}
}

// The warning for one type and scope is repeated at most every
// dropWarnInterval, so a mismatch that lasts stays visible without flooding.
func TestAudit_DropWarningRepeatsAfterTheInterval(t *testing.T) {
	if dropWarnInterval != 10*time.Minute {
		t.Fatalf("dropWarnInterval = %v, want 10m", dropWarnInterval)
	}
	var w dropWarnings
	key := dropKey{kind: "rate_limit", scope: "smtp"}
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	if !w.allow(key, t0) {
		t.Fatal("the first drop must be logged")
	}
	if w.allow(key, t0.Add(dropWarnInterval-time.Second)) {
		t.Fatal("logged again within the interval")
	}
	if !w.allow(dropKey{kind: "state", scope: "smtp"}, t0.Add(time.Second)) {
		t.Fatal("another type of the same scope must have its own first line")
	}
	if !w.allow(key, t0.Add(dropWarnInterval)) {
		t.Fatal("not logged again once the interval had passed")
	}
	if w.allow(key, t0.Add(dropWarnInterval+time.Minute)) {
		t.Fatal("the interval must restart from the last line")
	}
}

// A node joins its peers inside NewCluster, before main.go has created any
// server: the join's push/pull hands it their state, and their gossip keeps
// arriving while its servers are created one after another. Nothing is wrong;
// without this, every restart would warn about all of it, with a hint blaming
// [[server]] names that match. Until the servers are registered, a drop is
// logged at Debug only.
func TestAudit_DropsWhileServersRegisterAreNotWarnedAbout(t *testing.T) {
	a := soloCluster(t, "node-a")
	a.Scoped("mx").SetStateDelegate(&stateRecorder{})
	a.Scoped("mx").RegisterRateLimitHandler(func([]byte) {})

	// node-b restarts into the cluster: memberlist merges node-a's state
	// inside Join, so before NewCluster returns.
	rec := &logRecorder{}
	b := startNode(t, Config{NodeName: "node-b", Peers: []string{memberAddr(a)}, Logger: slog.New(rec)})
	if n := b.NumMembers(); n != 2 {
		t.Fatalf("node-b sees %d members after the join, want 2", n)
	}

	// Gossip while the servers are created: "mx" has its connection tracker
	// and not yet its rate limiter, "submission" nothing yet.
	b.Scoped("mx").RegisterConnectionStateHandler(func([]byte) {})
	b.NotifyMsg(wireMessage{Type: MessageTypeRateLimit, Scope: "mx", Node: "node-a", Seq: 1}.bytes(t))
	b.NotifyMsg(wireMessage{Type: MessageTypeAuthRateLimit, Scope: "submission", Node: "node-a"}.bytes(t))

	for _, msg := range []string{unknownScopeStateLine, unknownScopeGossipLine} {
		for _, line := range rec.lines(slog.LevelWarn, msg) {
			t.Errorf("warned while the servers were being registered: %q %v", msg, line)
		}
	}

	// Still there to see when debugging. memberlist's own periodic push/pull
	// may add a state line, so at least the join's.
	state := rec.lines(slog.LevelDebug, startingStateLine)
	if len(state) == 0 {
		t.Errorf("no debug line for the state dropped at the join")
	}
	for _, line := range state {
		expectAttrs(t, line, map[string]string{"scope": "mx"})
	}
	gossip := rec.lines(slog.LevelDebug, startingGossipLine)
	if len(gossip) != 2 {
		t.Fatalf("%d debug lines for two dropped messages, want 2", len(gossip))
	}
	expectAttrs(t, gossip[0], map[string]string{"type": "rate_limit", "scope": "mx", "from": "node-a"})
	expectAttrs(t, gossip[1], map[string]string{"type": "auth_rate_limit", "scope": "submission", "from": "node-a"})
}

// Once every server has registered (main.go says so with ServersRegistered), a
// scope nothing here handles is a mismatch again: warned about at its first
// drop, which the drops while starting did not use up, and counted as
// unknown_scope where those were counted as starting.
func TestAudit_UnknownScopeIsWarnedAboutOnceServersAreRegistered(t *testing.T) {
	rec := &logRecorder{}
	c := startNode(t, Config{NodeName: "node-b", Logger: slog.New(rec)})
	m := newTestMetrics("cluster_servers_registered")
	c.SetMetrics(m)

	smtp := wireMessage{Type: MessageTypeRateLimit, Scope: "smtp", Node: "node-a"}.bytes(t)
	smtpState, err := json.Marshal(map[string][]byte{"smtp": []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	c.NotifyMsg(smtp)
	c.MergeRemoteState(smtpState, true)

	c.Scoped("mx").RegisterRateLimitHandler(func([]byte) {})
	c.Scoped("mx").SetStateDelegate(&stateRecorder{})
	c.ServersRegistered()

	c.NotifyMsg(smtp)
	c.NotifyMsg(smtp)
	c.MergeRemoteState(smtpState, false)

	gossip := rec.lines(slog.LevelWarn, unknownScopeGossipLine)
	if len(gossip) != 1 {
		t.Fatalf("%d warnings for two messages to an unknown server, want 1", len(gossip))
	}
	expectAttrs(t, gossip[0], map[string]string{"type": "rate_limit", "scope": "smtp", "local_scopes": "[mx]"})
	expectHint(t, gossip[0], "[[server]] names must match on every node of the cluster")
	state := rec.lines(slog.LevelWarn, unknownScopeStateLine)
	if len(state) != 1 {
		t.Fatalf("%d warnings for state of an unknown server, want 1", len(state))
	}
	expectAttrs(t, state[0], map[string]string{"scope": "smtp", "local_scopes": "[mx]"})

	for _, want := range []struct {
		kind, reason string
		n            float64
	}{
		{"rate_limit", "starting", 1}, {"rate_limit", "unknown_scope", 2},
		{"state", "starting", 1}, {"state", "unknown_scope", 1},
	} {
		if got := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues(want.kind, want.reason)); got != want.n {
			t.Errorf("%s drops counted as %s: %v, want %v", want.kind, want.reason, got, want.n)
		}
	}
}

// What a node warns, once, when its process never calls ServersRegistered.
const serversNeverRegisteredLine = "cluster: ServersRegistered was never called - treating this node's servers as registered"

// main.go calls ServersRegistered after its server loop. Were a process to
// leave the call out, every drop would stay at Debug for good, the mismatches
// the warning is for among them. So a start ends by itself: the first drop
// serversRegisteredDeadline after the cluster started says, once, that the call
// never came, and from then on the servers count as registered.
func TestAudit_StartEndsAtTheDeadlineWithoutServersRegistered(t *testing.T) {
	rec := &logRecorder{}
	c := offlineCluster(slog.New(rec))
	m := newTestMetrics("cluster_never_registered")
	c.SetMetrics(m)
	c.Scoped("mx").RegisterRateLimitHandler(func([]byte) {})
	c.Scoped("mx").SetStateDelegate(&stateRecorder{})

	started := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := started
	c.startedAt, c.now = started, func() time.Time { return now }
	c.starting.Store(true) // as NewCluster leaves it

	smtp := wireMessage{Type: MessageTypeRateLimit, Scope: "smtp", Node: "node-a"}.bytes(t)
	smtpState, err := json.Marshal(map[string][]byte{"smtp": []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}

	// A slow start is still a start.
	now = started.Add(serversRegisteredDeadline - time.Second)
	c.NotifyMsg(smtp)
	c.MergeRemoteState(smtpState, false)
	for _, msg := range []string{serversNeverRegisteredLine, unknownScopeGossipLine, unknownScopeStateLine} {
		if lines := rec.lines(slog.LevelWarn, msg); len(lines) != 0 {
			t.Fatalf("warned %q within the deadline: %v", msg, lines)
		}
	}

	// Past it, the next drop ends the start and is warned about as any other.
	now = started.Add(serversRegisteredDeadline)
	c.NotifyMsg(smtp)
	c.NotifyMsg(smtp)
	c.MergeRemoteState(smtpState, false)

	never := rec.lines(slog.LevelWarn, serversNeverRegisteredLine)
	if len(never) != 1 {
		t.Fatalf("%d warnings that ServersRegistered was never called, want 1", len(never))
	}
	expectAttrs(t, never[0], map[string]string{"waited": serversRegisteredDeadline.String()})
	if c.starting.Load() {
		t.Error("still starting past the deadline")
	}
	if n := len(rec.lines(slog.LevelWarn, unknownScopeGossipLine)); n != 1 {
		t.Errorf("%d warnings for gossip to an unknown server, want 1", n)
	}
	if n := len(rec.lines(slog.LevelWarn, unknownScopeStateLine)); n != 1 {
		t.Errorf("%d warnings for state of an unknown server, want 1", n)
	}
	for _, want := range []struct {
		kind, reason string
		n            float64
	}{
		{"rate_limit", "starting", 1}, {"rate_limit", "unknown_scope", 2},
		{"state", "starting", 1}, {"state", "unknown_scope", 1},
	} {
		if got := testutil.ToFloat64(m.ClusterGossipDropped.WithLabelValues(want.kind, want.reason)); got != want.n {
			t.Errorf("%s drops counted as %s: %v, want %v", want.kind, want.reason, got, want.n)
		}
	}
}

// --- helpers shared by the cluster review tests ---

// newTestMetrics returns metrics under a namespace no other call in this
// process uses. metrics.New registers with the default Prometheus registry,
// which panics on a name registered twice, so a fixed namespace panicked the
// second time a test ran (go test -count=2).
func newTestMetrics(name string) *metrics.Metrics {
	return metrics.New(fmt.Sprintf("%s_%d", name, testMetricsRuns.Add(1)))
}

var testMetricsRuns atomic.Int64

// offlineCluster is a Cluster with no memberlist behind it. Tests call what
// memberlist would: NotifyMsg, MergeRemoteState, NotifyLeave. Not made by
// NewCluster, it is never starting: it stands for a node whose servers are
// registered.
func offlineCluster(logger *slog.Logger) *Cluster {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Cluster{logger: logger, done: make(chan struct{})}
}

// wireMessage is the gossip envelope as it travels, spelled out here so that a
// change to what peers on another build must read fails a test.
type wireMessage struct {
	Type    MessageType     `json:"type"`
	Scope   string          `json:"scope,omitempty"`
	Node    string          `json:"node,omitempty"`
	Seq     int64           `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

func (m wireMessage) bytes(t *testing.T) []byte {
	t.Helper()
	if m.Payload == nil {
		m.Payload = json.RawMessage(`{}`)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// logRecorder keeps every record logged through it.
type logRecorder struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (h *logRecorder) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}
func (h *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logRecorder) WithGroup(string) slog.Handler      { return h }

// lines returns the attributes of each record logged at level with message msg.
func (h *logRecorder) lines(level slog.Level, msg string) []map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]string
	for _, r := range h.records {
		if r.Level != level || r.Message != msg {
			continue
		}
		attrs := map[string]string{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.String()
			return true
		})
		out = append(out, attrs)
	}
	return out
}

func expectAttrs(t *testing.T, line, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := line[k]; !ok || got != v {
			t.Errorf("%s = %q, want %q (line: %v)", k, got, v, line)
		}
	}
}

func expectHint(t *testing.T, line map[string]string, want string) {
	t.Helper()
	if !strings.Contains(line["hint"], want) {
		t.Errorf("hint = %q, want it to say %q", line["hint"], want)
	}
}

// payloads records what a handler was given, in order.
type payloads struct {
	mu  sync.Mutex
	got []string
}

func (p *payloads) add(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, string(data))
}

func (p *payloads) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.got...)
}

// stateRecorder is a state delegate that counts the state merged into it.
type stateRecorder struct {
	mu     sync.Mutex
	merged int
}

func (s *stateRecorder) GetState() []byte { return []byte(`{}`) }
func (s *stateRecorder) MergeState([]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.merged++
}

func (s *stateRecorder) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.merged
}
