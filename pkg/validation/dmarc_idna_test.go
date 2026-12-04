package validation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

type idnaTestResolver func(string) ([]string, error)

func (r idnaTestResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r(name)
}

func TestCheckDMARCInternationalizedDomain(t *testing.T) {
	const uLabelDomain = "bücher.example"
	const aLabelDomain = "xn--bcher-kva.example"
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := idnaTestResolver(func(name string) ([]string, error) {
		switch name {
		case "_dmarc." + aLabelDomain:
			return []string{"v=DMARC1; p=reject; aspf=s; adkim=s"}, nil
		case "test._domainkey." + aLabelDomain:
			return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(publicKey)}, nil
		default:
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
	})

	for _, tt := range []struct {
		name       string
		fromDomain string
		dkimDomain string
	}{
		{"U-label From and A-label SPF", uLabelDomain, ""},
		{"U-label From and A-label DKIM", uLabelDomain, aLabelDomain},
		{"A-label From and U-label DKIM", aLabelDomain, uLabelDomain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			message := "From: sender@" + tt.fromDomain + "\r\n\r\nTest message.\r\n"
			var spfResult *SPFResult
			if tt.dkimDomain == "" {
				spfResult = &SPFResult{Domain: aLabelDomain, Result: authres.SPFResult{Value: authres.ResultPass}}
			} else {
				var signed strings.Builder
				err := dkim.Sign(&signed, strings.NewReader(message), &dkim.SignOptions{
					Domain:   tt.dkimDomain,
					Selector: "test",
					Signer:   privateKey,
				})
				if err != nil {
					t.Fatal(err)
				}
				message = signed.String()
			}
			result, err := CheckDMARC(t.Context(), message, spfResult, "junk", resolver, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.Policy != "reject" || result.NoDMARCRecord {
				t.Errorf("expected the A-label domain's reject policy, got %+v", result)
			}
			if !result.Pass || result.ShouldBeJunk || result.SPFAligned != (spfResult != nil) || result.DKIMAligned != (tt.dkimDomain != "") {
				t.Errorf("expected DMARC pass with aligned authentication, got %+v", result)
			}
		})
	}
}

func TestCheckDMARCInvalidIDN(t *testing.T) {
	resolver := idnaTestResolver(func(name string) ([]string, error) {
		t.Errorf("unexpected lookup for malformed From domain: %q", name)
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	})
	message := "From: sender@ab\u200dcd.example\r\n\r\nTest message.\r\n"
	result, err := CheckDMARC(t.Context(), message, nil, "junk", resolver, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Pass || len(result.FailureReasons) != 1 || result.FailureReasons[0] != "invalid From address format" {
		t.Errorf("expected malformed From address result, got %+v", result)
	}
}

func TestDMARCInternationalizedRelaxedAlignment(t *testing.T) {
	if !isAligned("mail.bücher.example", "xn--bcher-kva.example", false) {
		t.Error("expected U-label subdomain to align with its A-label organizational domain")
	}
	if isAligned("mail.bücher.example", "xn--bcher-kva.example", true) {
		t.Error("expected strict alignment to require identical domains")
	}
}
