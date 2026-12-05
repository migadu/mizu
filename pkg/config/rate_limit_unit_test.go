package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// PR #29 review, F4: a rate-limit dimension says what its limit counts with
// unit = "connections" | "messages" | "recipients". A key that is not known
// yet at the unit's stage leaves the dimension without a key there, and a
// dimension without a key is skipped: it would never limit anything. So such a
// combination is refused at load, like an unknown unit. The dimensions are
// decoded from TOML as the loader does, so the operator-facing key is tested.
func TestAudit_RateLimitUnitMustFitTheKeys(t *testing.T) {
	for _, tc := range []struct {
		keys, unit string
		wantErr    string // substring of the error; "" = accepted
	}{
		{`["IP"]`, "", ""},
		{`["TO"]`, "", ""},
		{`["IP"]`, "connections", ""},
		{`["ip", "IP"]`, "Connections", ""},
		{`["IP"]`, "messages", ""},
		{`["IP", "FROM"]`, "MESSAGES", ""},
		{`["AUTHENTICATED_USER"]`, "messages", ""},
		{`["IP"]`, "recipients", ""},
		{`["FROM_DOMAIN"]`, "recipients", ""},
		{`["IP", "TO_DOMAIN"]`, "recipients", ""},
		{`["IP", "FROM"]`, "connections", "unit 'connections'"},
		{`["AUTHENTICATED_USER"]`, "connections", "unit 'connections'"},
		{`["TO"]`, "connections", "unit 'connections'"},
		{`["TO"]`, "messages", "unit 'messages'"},
		{`["FROM", "to_domain"]`, "messages", "unit 'messages'"},
		{`["IP"]`, "emails", "'connections', 'messages', or 'recipients'"},
	} {
		t.Run(tc.keys+" unit="+tc.unit, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Local = true
			cfg.Servers = []ServerConfig{auditTestServer()}
			src := "enabled = true\n[[dimensions]]\nname = \"dim\"\nkeys = " + tc.keys + "\nlimit = 10\nwindow_seconds = 60\n"
			if tc.unit != "" {
				src += fmt.Sprintf("unit = %q\n", tc.unit)
			}
			if _, err := toml.Decode(src, &cfg.Servers[0].RateLimit); err != nil {
				t.Fatalf("decode: %v", err)
			}

			err := cfg.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("accepted, want an error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), `rate_limit.dimensions[0] ("dim")`):
				t.Fatalf("error %q does not name the dimension", err)
			}
		})
	}
}

// validateRateLimitTOML loads src as the [server.rate_limit] table of an
// otherwise valid config and validates it.
func validateRateLimitTOML(t *testing.T, src string) error {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Local = true
	cfg.Servers = []ServerConfig{auditTestServer()}
	if _, err := toml.Decode(src, &cfg.Servers[0].RateLimit); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return cfg.Validate()
}

// PR #29 review, round 2: a dimension's windows are kept under its name, so
// two dimensions with one name and the same keys count into the same windows.
// With unit, "same keys, another unit" is the natural way to add a second IP
// limit, and a copied block that kept its name poured its messages into the
// other's connections without a word. A name must be unique, compared
// case-insensitively like a dimension's keys and unit.
func TestAudit_RateLimitDimensionNamesMustBeUnique(t *testing.T) {
	for _, tc := range []struct {
		first, second string
		wantErr       bool
	}{
		{"per-ip", "per-ip-connections", false},
		{"per-ip", "per-ip", true},
		{"per-ip", "PER-IP", true},
		{"", "", true},
	} {
		t.Run(tc.first+" "+tc.second, func(t *testing.T) {
			err := validateRateLimitTOML(t, fmt.Sprintf(`enabled = true
[[dimensions]]
name = %q
keys = ["IP"]
limit = 100
window_seconds = 60
unit = "messages"
[[dimensions]]
name = %q
keys = ["IP"]
limit = 3
window_seconds = 60
unit = "connections"
`, tc.first, tc.second))
			switch {
			case !tc.wantErr && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.wantErr && err == nil:
				t.Fatal("accepted, want the repeated name refused")
			case tc.wantErr && !strings.Contains(err.Error(), fmt.Sprintf("rate_limit.dimensions[1] (%q)", tc.second)):
				t.Fatalf("error %q does not name the second dimension", err)
			case tc.wantErr && !strings.Contains(err.Error(), "rate_limit.dimensions[0]"):
				t.Fatalf("error %q does not name the first dimension", err)
			}
		})
	}
}

// PR #29 review, round 2: window_seconds is documented as defaulting to 60,
// but nothing applied the default, so a dimension without it had a zero
// window that restarts at every check and never limited anything. Left out
// or 0 now means 60 (the limiter side is TestAudit_RateLimitWindowDefaultsToAMinute
// in pkg/smtp); a negative window is refused.
func TestAudit_RateLimitWindowSecondsMustNotBeNegative(t *testing.T) {
	for _, tc := range []struct {
		window  string // TOML line, "" = left out
		wantErr bool
	}{
		{"", false},
		{"window_seconds = 0", false},
		{"window_seconds = 3600", false},
		{"window_seconds = -1", true},
	} {
		t.Run(tc.window, func(t *testing.T) {
			err := validateRateLimitTOML(t, "enabled = true\n[[dimensions]]\nname = \"dim\"\nkeys = [\"IP\"]\nlimit = 10\n"+tc.window+"\n")
			switch {
			case !tc.wantErr && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.wantErr && err == nil:
				t.Fatal("accepted, want a negative window refused")
			case tc.wantErr && !strings.Contains(err.Error(), `rate_limit.dimensions[0] ("dim") window_seconds`):
				t.Fatalf("error %q does not name the dimension and its window", err)
			}
		})
	}
}
