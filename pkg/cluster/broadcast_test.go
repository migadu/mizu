package cluster

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestBroadcastReachesEveryPeer(t *testing.T) {
	newNode := func(name string, peers []string) *Cluster {
		t.Helper()
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		c, err := NewCluster(Config{NodeName: name, BindAddr: "127.0.0.1", BindPort: port, Peers: peers})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Shutdown() })
		return c
	}

	sender := newNode("sender", nil)
	senderAddr := sender.LocalNode().Address()
	const peers = 4
	type receivedMessage struct {
		peer    string
		kind    MessageType
		payload string
	}
	received := make(chan receivedMessage, peers*3)
	for i := 0; i < peers; i++ {
		peer := newNode(fmt.Sprintf("peer-%d", i), []string{senderAddr})
		record := func(kind MessageType) func([]byte) {
			return func(data []byte) {
				received <- receivedMessage{peer.LocalNodeName(), kind, string(data)}
			}
		}
		peer.RegisterConnectionStateHandler(record(MessageTypeConnectionState))
		peer.RegisterRateLimitHandler(record(MessageTypeRateLimit))
		peer.RegisterAuthRateLimitHandler(record(MessageTypeAuthRateLimit))
	}
	if got := sender.NumMembers(); got != peers+1 {
		t.Fatalf("sender sees %d members, want %d", got, peers+1)
	}

	const payload = `{"fixture":"every peer"}`
	for _, send := range []func([]byte) error{
		sender.BroadcastConnectionState, sender.BroadcastRateLimit, sender.BroadcastAuthRateLimit,
	} {
		if err := send([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	want := make(map[receivedMessage]bool, peers*3)
	for i := 0; i < peers; i++ {
		name := fmt.Sprintf("peer-%d", i)
		for _, kind := range []MessageType{MessageTypeConnectionState, MessageTypeRateLimit, MessageTypeAuthRateLimit} {
			want[receivedMessage{name, kind, payload}] = true
		}
	}
	for len(want) > 0 {
		select {
		case msg := <-received:
			delete(want, msg)
		case <-ctx.Done():
			t.Fatalf("messages never received: %+v", want)
		}
	}
}
