package main

import (
	"testing"
	"time"

	"migadu/mizu/pkg/config"
	"migadu/mizu/pkg/smtp"
)

// PR #29 review: go-smtp v1.0.3 arms the read deadline itself before every
// read of the client's input, so the server runSMTPServerInstance builds
// (newSMTPServer) must carry the message body's budgets as well as
// timeout_seconds. Without DataReadTimeout and DataTimeout, go-smtp bounds a
// body by timeout_seconds alone, re-armed before every read: a pause mid-body
// longer than timeout_seconds drops the client, and a body trickled a byte at
// a time has no limit. pkg/smtp's session_timeouts_test.go shows both on the
// wire.
func TestNewSMTPServerHandsGoSMTPTheTimeouts(t *testing.T) {
	cfg := &config.ServerConfig{Type: "relay", Name: "test-mx", TimeoutSeconds: 10}
	server := newSMTPServer(nil, cfg)

	if server.ReadTimeout != 10*time.Second || server.WriteTimeout != 10*time.Second {
		t.Errorf("ReadTimeout %v, WriteTimeout %v, want timeout_seconds (10s) for both", server.ReadTimeout, server.WriteTimeout)
	}
	if server.DataReadTimeout != smtp.DataBlockTimeout {
		t.Errorf("DataReadTimeout %v, want smtp.DataBlockTimeout (%v): each wait inside a body", server.DataReadTimeout, smtp.DataBlockTimeout)
	}
	if server.DataTimeout != smtp.DataPhaseBudget {
		t.Errorf("DataTimeout %v, want smtp.DataPhaseBudget (%v): a whole DATA body", server.DataTimeout, smtp.DataPhaseBudget)
	}
}
