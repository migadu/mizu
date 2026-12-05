package validation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
)

// Audit B2 (docs/security-audit-todo.md): a From header that net/mail cannot
// parse used to return before any DMARC lookup with Policy "none" and
// ShouldBeJunk false, so none of the reject / quarantine / junk branches in the
// session fired. A spoofer only had to break the syntax slightly - lenient
// MUAs still display the victim's address - to get past a p=reject domain as
// clean mail. With no parseable domain there is no policy to look up, so the
// message is marked as junk.
//
// No From here yields one domain: parseFromForDMARC refuses it, or the address
// it returns holds a second '@'. Each must get exactly that verdict, since a
// From whose domain is read is judged on dmarc.io's p=reject instead.
// "CEO [x] <ceo@dmarc.io>" was on this list; its unquoted name is now dropped
// and the address evaluated, like the other names of dmarcAuditDisplayNames.
func TestAudit_DMARCUnparseableFromIsJunk(t *testing.T) {
	for _, from := range []string{
		"CEO <ceo@dmarc.io>>",
		"CEO <ceo@dmarc.io",
		"<ceo@dmarc.io> CEO",
		"ceo@dmarc.io;",
		"ceo@dmarc.io.",
		`CEO <"ceo@"@dmarc.io>`,
		`"ceo@dmarc.io"@dmarc.io`,
	} {
		raw := "From: " + from + "\r\nTo: r@example.com\r\nSubject: x\r\n\r\nbody\r\n"
		spf := &SPFResult{Domain: "evil.test", Result: authres.SPFResult{Value: authres.ResultFail}}
		res, err := CheckDMARC(context.Background(), raw, spf, "junk", nil, 0, nil)
		if err != nil {
			continue // refusing to evaluate is handled by the caller; not a pass
		}
		if res.Pass || !res.ShouldBeJunk || res.Policy != "none" {
			t.Errorf("From %q: pass=%v junk=%v policy=%q reasons=%q; want the unparseable-From junk verdict",
				from, res.Pass, res.ShouldBeJunk, res.Policy, res.FailureReasons)
		}
	}
}

// dmarcAuditDisplayNames are display names a From header may carry in front of
// its angle-addr. net/mail's default decoder knows only UTF-8, US-ASCII and
// ISO-8859-1, and its parser fails the address when the display name begins
// with an encoded word in any other charset (how mail clients encode a name)
// or has more words after one; the unquoted names (specials, raw 8-bit) are
// invalid RFC 5322 that clients building the header by hand send and
// receivers read as the angle-addr. UTF-8 and ISO-8859-1 were always read;
// they stay here to show they still are. Dropping the name for its angle-addr
// reads every one of these, so they do not show that encoded words are decoded:
// dmarcAuditEncodedNameFroms does.
var dmarcAuditDisplayNames = map[string]string{
	"utf-8":                      "=?utf-8?Q?Fran=C3=A7ois?=",
	"iso-8859-1":                 "=?iso-8859-1?Q?Fran=E7ois?=",
	"windows-1252":               "=?windows-1252?Q?Fran=E7ois?=",
	"windows-1252 between words": "Jean =?windows-1252?Q?Fran=E7ois?= Doe",
	"iso-8859-2":                 "=?iso-8859-2?Q?Bo=BEena?=",
	"iso-8859-15":                "=?iso-8859-15?Q?S=F8ren?=",
	"windows-1250":               "=?windows-1250?Q?Du=9Aan?=",
	"windows-1251":               "=?windows-1251?B?yOLg7Q==?=",
	"koi8-r":                     "=?koi8-r?B?6dfBzg==?=",
	"ISO-2022-JP":                "=?ISO-2022-JP?B?GyRCOzNFRBsoQg==?=",
	"Shift_JIS":                  "=?Shift_JIS?B?jlKTYw==?=",
	"EUC-KR":                     "=?EUC-KR?B?sei/tQ==?=",
	"ks_c_5601-1987":             "=?ks_c_5601-1987?B?sei/tQ==?=",
	"Big5":                       "=?Big5?B?pP2kcKn6?=",
	"GB2312":                     "=?GB2312?B?zfXQocP3?=",
	"unquoted comma":             "Doe, Jane",
	"unquoted square bracket":    "Jane [Example Corp]",
	"unquoted bracketed word":    "CEO [x]", // was in TestAudit_DMARCUnparseableFromIsJunk
	"raw 8-bit name":             "Fran\xe7ois Doe",
}

// dmarcAuditEncodedNameFroms are From headers, %s standing for the address,
// whose display name is an encoded word in a charset net/mail's default
// decoder does not know, where dropping an unquoted name cannot reach the
// address: a comment after an addr-spec (RFC 2047 section 5(2) allows encoded
// words there), a group's display name, and a name in front of '<' with a
// quoted '@', which the DMARC parse never drops. Only the pass-through decoder
// reads them: with net/mail's default one each is junk.
var dmarcAuditEncodedNameFroms = map[string]string{
	"windows-1252 comment":           "%s (=?windows-1252?Q?Fran=E7ois?=)",
	"koi8-r comment":                 "%s (=?koi8-r?B?6dfBzg==?=)",
	"koi8-r group name":              "=?koi8-r?B?6dfBzg==?=: %s;",
	"koi8-r before a quoted at sign": `=?koi8-r?B?6dfBzg==?= "Jane@Example" <%s>`,
}

// dmarcAuditFroms returns a From header for addr with each display name of
// dmarcAuditDisplayNames and each form of dmarcAuditEncodedNameFroms.
func dmarcAuditFroms(addr string) map[string]string {
	froms := make(map[string]string, len(dmarcAuditDisplayNames)+len(dmarcAuditEncodedNameFroms))
	for name, display := range dmarcAuditDisplayNames {
		froms[name] = display + " <" + addr + ">"
	}
	for name, form := range dmarcAuditEncodedNameFroms {
		froms[name] = fmt.Sprintf(form, addr)
	}
	return froms
}

// PR #29 review: CheckDMARC read From with net/mail's default parser, so every
// From of dmarcAuditFroms but the UTF-8 and ISO-8859-1 names was "invalid From
// header format" and junked: SPF passing and aligned, a domain with p=reject,
// and delivered with "X-Junk: yes" all the same. From is now read with the
// submission check's parser and a stricter name rule (parseFromForDMARC):
// encoded words pass through undecoded, an unquoted name without an '@' or a
// '>' is dropped for its angle-addr, and only the address is used.
func TestAudit_DMARCFromWithAnyDisplayNameIsEvaluated(t *testing.T) {
	resolver := fakeSPFDNS{txt: map[string][]string{"_dmarc.example.org": {"v=DMARC1; p=reject"}}}
	spf := &SPFResult{Domain: "example.org", Result: authres.SPFResult{Value: authres.ResultPass}}
	for name, from := range dmarcAuditFroms("francois@example.org") {
		t.Run(name, func(t *testing.T) {
			raw := "From: " + from + "\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if !res.Pass || !res.SPFAligned || res.ShouldBeJunk || res.Policy != "reject" {
				t.Fatalf("pass=%v spf_aligned=%v junk=%v policy=%q reasons=%q; want an aligned pass under example.org's p=reject",
					res.Pass, res.SPFAligned, res.ShouldBeJunk, res.Policy, res.FailureReasons)
			}
		})
	}
}

// The other side of the same parse: a spoof whose display name is in such a
// charset, or unquoted, was junk at most, though the domain it shows publishes
// p=reject. Its domain's policy now applies, which also shows the address was
// evaluated: an unparseable From gets policy none.
func TestAudit_DMARCSpoofWithAnyDisplayNameGetsTheDomainsPolicy(t *testing.T) {
	resolver := fakeSPFDNS{txt: map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}}
	spf := &SPFResult{Domain: "example.net", Result: authres.SPFResult{Value: authres.ResultPass}}
	for name, from := range dmarcAuditFroms("ceo@example.com") {
		t.Run(name, func(t *testing.T) {
			raw := "From: " + from + "\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.Pass || res.NoDMARCRecord || res.Policy != "reject" {
				t.Fatalf("pass=%v no_record=%v policy=%q reasons=%q; want example.com's p=reject, unaligned",
					res.Pass, res.NoDMARCRecord, res.Policy, res.FailureReasons)
			}
		})
	}
}

// What the DMARC parse does not read is still junk, before any lookup: a From
// that does not parse even with an unquoted name dropped, one with two
// addresses, and one whose unquoted name holds an '@' or a '>'. RFC 5322
// allows white space around the '@' of an addr-spec (section 3.4.1 only
// discourages it), so a reader that follows the grammar takes
// "ceo @ example.com" for the address ceo@example.com - Python's legacy parser
// does, for each spacing below, and net/mail does for "ceo@ example.com" -
// while dropping the name evaluated the angle-addr's domain instead. A '>' in
// front of the '<' ends an address whose '<' is missing, the one a lenient
// reader takes (Python's legacy parser reads "Jane> <x@example.net>" as Jane).
// And a name holding a '<' is dropped only up to that first '<', where a
// lenient reader's address starts (Python's legacy parser reads
// "Jane < Doe <x@example.net>" as Doe): what follows does not parse.
// Both domains publish p=reject and SPF passes for example.net, so a wrongly
// extracted address would show as a policy or a pass.
func TestAudit_DMARCFromWithoutOneAgreedAddressIsStillJunk(t *testing.T) {
	resolver := fakeSPFDNS{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject"},
		"_dmarc.example.net": {"v=DMARC1; p=reject"},
	}}
	spf := &SPFResult{Domain: "example.net", Result: authres.SPFResult{Value: authres.ResultPass}}
	for name, from := range map[string]string{
		"unterminated angle-addr":            "=?koi8-r?B?6dfBzg==?= <ceo@example.com",
		"text after the angle-addr":          "<ceo@example.com> =?koi8-r?B?6dfBzg==?=",
		"two angle-addrs":                    "=?Shift_JIS?B?jlKTYw==?= <boss> <x@example.net>",
		"address as unquoted name":           "ceo@example.com <x@example.net>",
		"space after the name's at sign":     "ceo@ example.com <x@example.net>",
		"tab after the name's at sign":       "ceo@\texample.com <x@example.net>",
		"space before the name's at sign":    "ceo @example.com <x@example.net>",
		"spaces around the name's at sign":   "ceo @ example.com <x@example.net>",
		"lone at sign between name words":    "Jane @ Example Corp <x@example.net>",
		"at sign starting the unquoted name": "@example.com <x@example.net>",
		"'>' before the angle-addr":          "Jane> <x@example.net>",
		"'<' in the unquoted name":           "Jane < Doe <x@example.net>",
		"address before an unquoted name":    "ceo@example.com, Doe, Jane <x@example.net>",
		"empty group":                        "undisclosed-recipients:;",
		"no address":                         "=?GB2312?B?zfXQocP3?=",
		"two addresses, encoded name":        "=?koi8-r?B?6dfBzg==?= <x@example.net>, CEO <ceo@example.com>",
		"two addresses, unquoted name":       "Doe, Jane <x@example.net>, ceo@example.com",
	} {
		t.Run(name, func(t *testing.T) {
			raw := "From: " + from + "\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.Pass || !res.ShouldBeJunk || res.Policy != "none" {
				t.Fatalf("pass=%v junk=%v policy=%q reasons=%q; want the unparseable-From junk verdict",
					res.Pass, res.ShouldBeJunk, res.Policy, res.FailureReasons)
			}
		})
	}
}

// Audit B3: relaxed alignment compared organizational domains, and the helper
// returned "" for any name the public suffix list cannot split - a name that
// is itself a public suffix (gov.in, gov.uk, github.io ...) or one with a
// trailing dot. Two failures compared equal, so SPF for "attacker.com." was
// "aligned" with a From at gov.in.
func TestAudit_RelaxedAlignmentNeverMatchesOnEmptyOrgDomain(t *testing.T) {
	for _, tc := range []struct {
		from, auth string
		want       bool
	}{
		{"gov.in", "attacker.com.", false},
		{"gov.uk", "attacker.com.", false},
		{"github.io", "attacker.com.", false},
		{"gov.in", "co.uk", false},
		{"gov.in", "com", false},
		{"gov.in", "", false},
		{"", "", false},
		// Legitimate cases keep working.
		{"gov.in", "gov.in", true},
		{"example.com", "mail.example.com", true},
		{"mail.example.com", "example.com", true},
		{"example.com", "example.com.", true},
		{"example.co.uk", "other.co.uk", false},
	} {
		if got := isAligned(tc.from, tc.auth, false); got != tc.want {
			t.Errorf("isAligned(%q, %q, relaxed) = %v, want %v", tc.from, tc.auth, got, tc.want)
		}
	}
}

func TestAudit_DMARCPublicSuffixFromNotAlignedWithTrailingDotSPF(t *testing.T) {
	dmarcRecords["gov.in"] = &dmarc.Record{Policy: dmarc.PolicyReject}
	t.Cleanup(func() { delete(dmarcRecords, "gov.in") })

	raw := "From: minister@gov.in\r\nTo: r@example.com\r\nSubject: x\r\n\r\nbody\r\n"
	spf := &SPFResult{Domain: "attacker.com.", Result: authres.SPFResult{Value: authres.ResultPass}}
	res, err := CheckDMARC(context.Background(), raw, spf, "junk", nil, 0, nil)
	if err != nil {
		t.Fatalf("CheckDMARC: %v", err)
	}
	if res.Pass || res.SPFAligned {
		t.Fatalf("SPF for attacker.com. must not align with gov.in: %+v", res)
	}
	if res.Policy != "reject" {
		t.Fatalf("policy = %q, want reject", res.Policy)
	}
}

type countingTXT struct {
	mu    chan struct{}
	count int
}

func (c *countingTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	c.mu <- struct{}{}
	c.count++
	<-c.mu
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// Audit B5: DKIM verification had no cap on the number of signatures. Each one
// costs a goroutine, a DNS TXT lookup and a pass over the body, so a message
// made of signature headers was a cheap amplifier.
func TestAudit_DKIMSignatureCountIsCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=evil.test; s=s%d;\r\n\th=from; bh=AAAA; b=AAAA\r\n", i)
	}
	b.WriteString("From: a@dmarc.io\r\nTo: r@example.com\r\nSubject: x\r\n\r\nbody\r\n")

	resolver := &countingTXT{mu: make(chan struct{}, 1)}
	if _, err := CheckDMARC(context.Background(), b.String(), nil, "junk", resolver, 0, nil); err != nil {
		t.Fatalf("CheckDMARC: %v", err)
	}
	if resolver.count > maxDKIMVerifications {
		t.Fatalf("%d DNS lookups for 200 signatures, want at most %d", resolver.count, maxDKIMVerifications)
	}
	if resolver.count == 0 {
		t.Fatal("expected the first signatures to be verified")
	}
}

// Audit B4: only _dmarc.<exact From domain> was queried. RFC 7489 §6.6.3 says
// to fall back to the organizational domain and apply its sp= (or p=) policy;
// without that, From: ceo@anything.victim.test walked past victim.test's
// p=reject as "no DMARC record".
func TestAudit_DMARCFallsBackToOrganizationalDomain(t *testing.T) {
	for name, tc := range map[string]struct {
		record     *dmarc.Record
		wantPolicy string
	}{
		"p applies to subdomains when sp is absent": {&dmarc.Record{Policy: dmarc.PolicyReject}, "reject"},
		"sp overrides p for subdomains":             {&dmarc.Record{Policy: dmarc.PolicyNone, SubdomainPolicy: dmarc.PolicyReject}, "reject"},
		"sp can also relax":                         {&dmarc.Record{Policy: dmarc.PolicyReject, SubdomainPolicy: dmarc.PolicyQuarantine}, "quarantine"},
	} {
		t.Run(name, func(t *testing.T) {
			dmarcRecords["victim.test"] = tc.record
			t.Cleanup(func() { delete(dmarcRecords, "victim.test") })

			raw := "From: ceo@anything.victim.test\r\nTo: r@example.com\r\nSubject: x\r\n\r\nbody\r\n"
			spf := &SPFResult{Domain: "evil.test", Result: authres.SPFResult{Value: authres.ResultPass}}
			resolver := &countingTXT{mu: make(chan struct{}, 1)}
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.NoDMARCRecord {
				t.Fatal("the organizational domain publishes a record; NoDMARCRecord must be false")
			}
			if res.Policy != tc.wantPolicy {
				t.Fatalf("policy = %q, want %q", res.Policy, tc.wantPolicy)
			}
			if res.Pass {
				t.Fatal("unaligned mail must not pass")
			}
		})
	}
}

// The exact domain's own record still wins over the organizational one.
func TestAudit_DMARCExactDomainRecordWinsOverOrganizational(t *testing.T) {
	dmarcRecords["victim.test"] = &dmarc.Record{Policy: dmarc.PolicyReject}
	dmarcRecords["sub.victim.test"] = &dmarc.Record{Policy: dmarc.PolicyNone}
	t.Cleanup(func() { delete(dmarcRecords, "victim.test"); delete(dmarcRecords, "sub.victim.test") })

	raw := "From: a@sub.victim.test\r\nTo: r@example.com\r\nSubject: x\r\n\r\nbody\r\n"
	res, err := CheckDMARC(context.Background(), raw, nil, "junk", &countingTXT{mu: make(chan struct{}, 1)}, 0, nil)
	if err != nil {
		t.Fatalf("CheckDMARC: %v", err)
	}
	if res.Policy != "none" {
		t.Fatalf("policy = %q, want the subdomain's own %q", res.Policy, "none")
	}
}

// txtLookup is a TXTResolver made of a function.
type txtLookup func(ctx context.Context, name string) ([]string, error)

func (f txtLookup) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f(ctx, name)
}

// PR #29 review: B4's organizational-domain fallback ran on every lookup error
// that was not temporary, and go-msgauth errors on a v=DMARC1 record it cannot
// parse: a misspelt or missing p, an invalid sp, a tag it refuses (ri=0, which
// RFC 7489's ABNF allows; pct=150, outside section 6.3's 0-100). Main read
// such a domain as having no record, junk when unaligned; the fallback applied
// the PARENT's policy instead, so a typo under a p=reject parent was a 550. RFC
// 7489 section 6.6.3 falls back only when the From domain has no DMARC record
// (step 3). A record without a valid p, or with an invalid sp, is read as
// p=none when its rua holds a syntactically valid URI, and asks for no DMARC
// processing otherwise (step 6): the From domain's own record either way,
// never the parent's.
func TestAudit_DMARCUnusableRecordIsNotReplacedByTheParents(t *testing.T) {
	const (
		noProcessing = "no DMARC processing" // step 6.2: as without a record, junk when unaligned
		policyNone   = "p=none"              // step 6.1: nothing enforced, nothing junked
	)
	for name, tc := range map[string]struct{ record, want string }{
		"misspelt p":                         {"v=DMARC1; p=quarantaine", noProcessing},
		"p missing":                          {"v=DMARC1; adkim=s", noProcessing},
		"invalid sp":                         {"v=DMARC1; p=none; sp=rejekt", noProcessing},
		"misspelt p, rua":                    {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com", policyNone},
		"p missing, rua with a limit":        {"v=DMARC1; rua=mailto:dmarc@example.com!10m", policyNone},
		"p missing, rua limit in upper case": {"v=DMARC1; rua=mailto:dmarc@example.com!10M", policyNone},
		"invalid sp, one rua URI":            {"v=DMARC1; p=none; sp=rejekt; rua=dmarc@example.com, mailto:dmarc@example.com", policyNone},
		// A rua without one syntactically valid DMARC URI is as none.
		"rua without a URI":           {"v=DMARC1; p=quarantaine; rua=dmarc@example.com", noProcessing},
		"rua with a bare scheme":      {"v=DMARC1; p=quarantaine; rua=mailto:", noProcessing},
		"rua with a space in its URI": {"v=DMARC1; p=quarantaine; rua=mailto:dmarc @example.com", noProcessing},
		"rua limit with a bad unit":   {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com!10x", noProcessing},
		"rua limit without digits":    {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com!", noProcessing},
		"rua limit with two units":    {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com!1kk", noProcessing},
		// A '!' inside a DMARC URI must be percent-encoded (section 6.4), so
		// the first '!' starts the size limit, and "b@example.com!10m" is not
		// one.
		"rua with an unencoded '!' and a limit": {"v=DMARC1; p=quarantaine; rua=mailto:a!b@example.com!10m", noProcessing},
		// Tag names are case-sensitive (RFC 6376 section 3.2, whose tag-value
		// syntax RFC 7489 section 6.3 uses): P is an unknown tag, so the
		// record has no p.
		"upper-case p tag name, rua": {"v=DMARC1; P=reject; rua=mailto:dmarc@example.com", policyNone},
		// p is valid and go-msgauth refuses another tag (ri=0, which RFC
		// 7489's ABNF allows; pct=150, outside section 6.3's 0-100) or a
		// piece without "=". RFC 7489 would apply p (none here); go-msgauth
		// cannot, so the record is unusable, as on main, whatever its rua.
		// Open (docs/security-audit-todo.md, B4).
		"ri=0":                       {"v=DMARC1; p=none; ri=0", noProcessing},
		"pct out of range, rua":      {"v=DMARC1; p=none; pct=150; rua=mailto:dmarc@example.com", noProcessing},
		"piece without =, rua":       {"v=DMARC1; p=none; rua=mailto:dmarc@example.com; x", noProcessing},
		"spaces around =, ri=0, rua": {"v=DMARC1; p = none ; ri = 0 ; rua = mailto:dmarc@example.com", noProcessing},
		// A policy written in upper case is a valid p (section 6.4's ABNF
		// literals ignore case) that only go-msgauth's case-sensitive parse
		// refuses, so RFC 7489 would apply it as written. Unusable as above
		// (also open), never read as p=none, whatever the rua.
		"upper-case p, rua":  {"v=DMARC1; p=Reject; rua=mailto:dmarc@example.com", noProcessing},
		"upper-case sp, rua": {"v=DMARC1; p=none; sp=Quarantine; rua=mailto:dmarc@example.com", noProcessing},
	} {
		t.Run(name, func(t *testing.T) {
			resolver := fakeSPFDNS{txt: map[string][]string{
				"_dmarc.mail.example.com": {tc.record},
				"_dmarc.example.com":      {"v=DMARC1; p=reject"},
			}}
			raw := "From: ceo@mail.example.com\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			spf := &SPFResult{Domain: "example.net", Result: authres.SPFResult{Value: authres.ResultPass}}
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.Pass || res.Policy != "none" {
				t.Fatalf("pass=%v policy=%q reasons=%q; the From domain's own record decides, never the parent's p=reject",
					res.Pass, res.Policy, res.FailureReasons)
			}
			switch tc.want {
			case noProcessing:
				if !res.NoDMARCRecord || !res.ShouldBeJunk {
					t.Fatalf("no_record=%v junk=%v; want no DMARC processing, junk as for a domain without a record",
						res.NoDMARCRecord, res.ShouldBeJunk)
				}
			case policyNone:
				if res.NoDMARCRecord || res.ShouldBeJunk {
					t.Fatalf("no_record=%v junk=%v; want the record read as p=none", res.NoDMARCRecord, res.ShouldBeJunk)
				}
			}
		})
	}
}

// Step 6 judges whichever record was retrieved, the From domain's or its
// organizational domain's. Without a parent policy to compare against, the
// change is this: a record with a misspelt p and a valid rua was no record,
// and unaligned mail was junked; it is p=none.
func TestAudit_DMARCRecordWithoutValidPolicyButWithReportURIIsPolicyNone(t *testing.T) {
	for name, from := range map[string]string{
		"at the From domain":           "ceo@example.com",
		"at the organizational domain": "ceo@mail.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			resolver := fakeSPFDNS{txt: map[string][]string{
				"_dmarc.example.com": {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com"},
			}}
			raw := "From: " + from + "\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			spf := &SPFResult{Domain: "example.net", Result: authres.SPFResult{Value: authres.ResultPass}}
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.Pass || res.Policy != "none" || res.NoDMARCRecord || res.ShouldBeJunk {
				t.Fatalf("pass=%v policy=%q no_record=%v junk=%v reasons=%q; want the record read as p=none",
					res.Pass, res.Policy, res.NoDMARCRecord, res.ShouldBeJunk, res.FailureReasons)
			}
		})
	}
}

// A record read as p=none under step 6 is "v=DMARC1; p=none", so its other
// tags take their defaults and SPF and DKIM align relaxed: a subdomain's mail
// signed by, or sent with an SPF domain of, its organizational domain passes.
func TestAudit_DMARCRecordReadAsPolicyNoneAlignsRelaxed(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := fakeSPFDNS{txt: map[string][]string{
		"_dmarc.mail.example.com":  {"v=DMARC1; p=quarantaine; rua=mailto:dmarc@example.com"},
		"s._domainkey.example.com": {"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)},
	}}
	unsigned := "From: ceo@mail.example.com\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
	var signed strings.Builder
	if err := dkim.Sign(&signed, strings.NewReader(unsigned), &dkim.SignOptions{Domain: "example.com", Selector: "s", Signer: key}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		raw  string
		spf  *SPFResult
		dkim bool // which of the two must align
	}{
		"DKIM signed by the organizational domain": {signed.String(), nil, true},
		"SPF for the organizational domain":        {unsigned, &SPFResult{Domain: "example.com", Result: authres.SPFResult{Value: authres.ResultPass}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := CheckDMARC(context.Background(), tc.raw, tc.spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			aligned := res.SPFAligned
			if tc.dkim {
				aligned = res.DKIMAligned
			}
			if !res.Pass || !aligned || res.NoDMARCRecord || res.Policy != "none" {
				t.Fatalf("pass=%v dkim_aligned=%v spf_aligned=%v no_record=%v policy=%q reasons=%q; want a relaxed-aligned pass under the record read as p=none",
					res.Pass, res.DKIMAligned, res.SPFAligned, res.NoDMARCRecord, res.Policy, res.FailureReasons)
			}
		})
	}
}

// The fallback still runs where step 3 puts it: the From domain answers with
// no DMARC record - no TXT at all, or only TXT that is not a DMARC1 record,
// which step 2 discards (go-msgauth errors on a malformed one before reading
// its version). A lookup that failed, temporarily or for good, does not say the
// From domain has no record: its own policy may be more lenient than the
// parent's, which therefore does not apply then either. And a DMARC1 record
// next to such a malformed one is the From domain's record, in either order of
// the answer: go-msgauth stops at the first "v=" record it cannot parse, so
// when the malformed one came first the parent's policy applied. Its p is
// quarantine, which is neither the parent's reject nor the p=none a record
// without a valid p can read as, so the record's own policy shows. Of two
// DMARC1 records the first applies, as go-msgauth takes it from an answer it
// can parse (step 5 would discard both; open). A record is DMARC's only when
// it starts with "v=" and its version is DMARC1 exactly (section 6.3: "MUST
// match precisely"); the malformed record ahead makes the answer reach
// unusableDMARCRecord, which reads the rest of the answer itself.
func TestAudit_DMARCOnlyAMissingRecordFallsBackToTheOrganizationalDomain(t *testing.T) {
	for name, tc := range map[string]struct {
		answer       []string // for _dmarc.mail.example.com; nil: the name does not exist
		err          error
		wantPolicy   string
		wantNoRecord bool
	}{
		"no record":                  {nil, nil, "reject", false},
		"only other TXT":             {[]string{"v=spf1 -all", "site-verification=x"}, nil, "reject", false},
		"unsupported version":        {[]string{"v=DMARC2; p=none"}, nil, "reject", false},
		"malformed non-DMARC record": {[]string{"v=spf1 a; mx"}, nil, "reject", false},
		"temporary failure":          {nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}, "none", true},
		// A REFUSED answer, say: neither temporary nor not-found.
		"permanent failure":                            {nil, &net.DNSError{Err: "server misbehaving"}, "none", true},
		"DMARC1 record after a malformed one":          {[]string{"v=spf1 a; mx", "v=DMARC1; p=quarantine"}, nil, "quarantine", false},
		"DMARC1 record before a malformed one":         {[]string{"v=DMARC1; p=quarantine", "v=spf1 a; mx"}, nil, "quarantine", false},
		"two DMARC1 records after a malformed one":     {[]string{"v=spf1 a; mx", "v=DMARC1; p=quarantine", "v=DMARC1; p=reject"}, nil, "quarantine", false},
		"DMARC1 tags not first, after a malformed one": {[]string{"v=spf1 a; mx", "x=1; v=DMARC1; p=none"}, nil, "reject", false},
		"lower-case version after a malformed one":     {[]string{"v=spf1 a; mx", "v=dmarc1; p=none"}, nil, "reject", false},
	} {
		t.Run(name, func(t *testing.T) {
			resolver := txtLookup(func(_ context.Context, name string) ([]string, error) {
				switch {
				case name == "_dmarc.example.com":
					return []string{"v=DMARC1; p=reject"}, nil
				case name == "_dmarc.mail.example.com" && tc.err != nil:
					return nil, tc.err
				case name == "_dmarc.mail.example.com" && tc.answer != nil:
					return tc.answer, nil
				}
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			})
			raw := "From: ceo@mail.example.com\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
			spf := &SPFResult{Domain: "example.net", Result: authres.SPFResult{Value: authres.ResultPass}}
			res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatalf("CheckDMARC: %v", err)
			}
			if res.Pass || res.Policy != tc.wantPolicy || res.NoDMARCRecord != tc.wantNoRecord {
				t.Fatalf("pass=%v policy=%q no_record=%v reasons=%q; want policy %q, no_record=%v",
					res.Pass, res.Policy, res.NoDMARCRecord, res.FailureReasons, tc.wantPolicy, tc.wantNoRecord)
			}
		})
	}
}

// A DMARC1 record next to a malformed one is the domain's record in either
// order of the answer, and all of it applies. While go-msgauth stopped at the
// malformed record ahead of it, that order read as no record, junk at most:
// whether a p=reject domain's policy applied depended on the order of its TXT
// records. example.com has no parent record to fall back to: its own p=reject
// gets unaligned mail the 550, and for mail.example.com, which publishes no
// record, its sp is the policy, its aspf=s keeps an SPF pass for example.com
// from aligning, and its adkim=s a DKIM signature by example.com.
func TestAudit_DMARCRecordNextToAMalformedOneAppliesInEitherOrder(t *testing.T) {
	const malformed = "v=spf1 a; mx"
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		from, record, spfDomain, wantPolicy string
		signed                              bool // DKIM-signed by example.com
	}{
		"p":                        {"ceo@example.com", "v=DMARC1; p=reject", "example.net", "reject", false},
		"sp, for a subdomain":      {"ceo@mail.example.com", "v=DMARC1; p=none; sp=quarantine", "example.net", "quarantine", false},
		"aspf=s, for a subdomain":  {"ceo@mail.example.com", "v=DMARC1; p=quarantine; aspf=s", "example.com", "quarantine", false},
		"adkim=s, for a subdomain": {"ceo@mail.example.com", "v=DMARC1; p=quarantine; adkim=s", "example.net", "quarantine", true},
	} {
		raw := "From: " + tc.from + "\r\nTo: r@example.net\r\nSubject: x\r\n\r\nbody\r\n"
		if tc.signed {
			var signed strings.Builder
			if err := dkim.Sign(&signed, strings.NewReader(raw), &dkim.SignOptions{Domain: "example.com", Selector: "s", Signer: key}); err != nil {
				t.Fatal(err)
			}
			raw = signed.String()
		}
		for order, answer := range map[string][]string{
			"after the malformed one":  {malformed, tc.record},
			"before the malformed one": {tc.record, malformed},
		} {
			t.Run(name+", "+order, func(t *testing.T) {
				resolver := fakeSPFDNS{txt: map[string][]string{
					"_dmarc.example.com":       answer,
					"s._domainkey.example.com": {"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)},
				}}
				spf := &SPFResult{Domain: tc.spfDomain, Result: authres.SPFResult{Value: authres.ResultPass}}
				res, err := CheckDMARC(context.Background(), raw, spf, "junk", resolver, 0, nil)
				if err != nil {
					t.Fatalf("CheckDMARC: %v", err)
				}
				if res.Pass || res.SPFAligned || res.DKIMAligned || res.NoDMARCRecord || res.Policy != tc.wantPolicy {
					t.Fatalf("pass=%v spf_aligned=%v dkim_aligned=%v no_record=%v junk=%v policy=%q reasons=%q; want example.com's record: policy %q, unaligned",
						res.Pass, res.SPFAligned, res.DKIMAligned, res.NoDMARCRecord, res.ShouldBeJunk, res.Policy, res.FailureReasons, tc.wantPolicy)
				}
			})
		}
	}
}
