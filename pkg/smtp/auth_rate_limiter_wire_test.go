package smtp

import (
	"encoding/json"
	"testing"
	"time"

	"migadu/mizu/pkg/cluster"
)

func TestAuthRateLimitEventFitsGossipEnvelope(t *testing.T) {
	want := AuthRateLimitEvent{
		Type: AuthRateLimitEventUsernameSuccess, Username: "sender@example.com",
		NodeID: "node-a", Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	payload, err := encodeEvent(want)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cluster.GossipMessage{Type: cluster.MessageTypeAuthRateLimit, Payload: payload})
	if err != nil {
		t.Fatalf("encode cluster envelope: %v", err)
	}
	var envelope cluster.GossipMessage
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	var got AuthRateLimitEvent
	if err := decodeEvent(envelope.Payload, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("decoded event = %+v, want %+v", got, want)
	}
}
