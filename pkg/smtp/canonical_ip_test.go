package smtp

import "testing"

// TestAudit_CanonicalIP pins the key the per-IP connection and rate limits count a
// peer under (ipv6_peer_key_test.go): the address in its canonical text form,
// 4-in-6 unmapped, never pooled by prefix. It has a file of its own because
// canonicalIP is new with that fix: ipv6_peer_key_test.go uses nothing the /64
// build lacks, so its tests can also be run against that build.
func TestAudit_CanonicalIP(t *testing.T) {
	cases := []struct{ in, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},           // 4-in-6 is the IPv4 peer
		{"2001:db8:1:2::1", "2001:db8:1:2::1"},      // the address, not its /64
		{"2001:DB8:1:2:0:0:0:1", "2001:db8:1:2::1"}, // one spelling per address
		{"not-an-ip", "not-an-ip"},                  // unparseable passes through
	}
	for _, c := range cases {
		if got := canonicalIP(c.in); got != c.want {
			t.Errorf("canonicalIP(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
