package validation

import (
	"io"
	"mime"
	"net/mail"
	"strings"
)

// headerAddressParser parses address headers for their addresses only. The
// display name is discarded, so encoded words in any charset are passed through
// undecoded: net/mail's default decoder knows only UTF-8, US-ASCII and
// ISO-8859-1, and its parser fails the address when the display name begins
// with an encoded word in any other charset (how mail clients encode a name).
// Dropping an unquoted name for its angle-addr gets past that only for a name
// in front of '<'. The decoder alone reads such a name in a comment after an
// addr-spec ("francois@example.org (=?windows-1252?Q?Fran=E7ois?=)", RFC 2047
// section 5(2)), as a group's name, or in front of '<' with a quoted '@',
// which the DMARC parse never drops. The decoder is only read (net/mail copies
// it per encoded word), so one value serves every goroutine.
var headerAddressParser = mail.AddressParser{WordDecoder: &mime.WordDecoder{
	CharsetReader: func(_ string, input io.Reader) (io.Reader, error) { return input, nil },
}}

// ParseHeaderAddresses returns the addresses of an address header, for pkg/smtp
// to authorize a submission's From and Sender with.
//
// A header that is valid RFC 5322 is taken as is. One whose display name holds
// specials left unquoted — "Jane @ Example Corp <a@b>", "Doe, Jane <a@b>" — is
// parsed again from its first '<' with the name dropped: clients that build the
// header by hand send these, receivers take the angle-addr, and nothing refused
// them before the header check existed. Only the address is authorized, so the
// name's syntax is not our concern.
//
// Except a name holding a token with text on both sides of an '@'. A lenient
// receiver may take "ceo@big.example, Bob, Smith <bob@example.com>" as two
// senders, one of them unauthorized — the strict path refuses that list, and
// the fallback must not wave it through — so such a name stays malformed and
// the client has to quote it. So does a name holding a '>'
// (parseHeaderAddresses). CheckDMARC is stricter (parseFromForDMARC).
//
// Address.Name is the raw display name for a charset other than UTF-8, US-ASCII
// and ISO-8859-1, so it is not fit to display or log as text.
func ParseHeaderAddresses(value string) ([]*mail.Address, error) {
	return parseHeaderAddresses(value, holdsAddressToken)
}

// parseFromForDMARC returns the addresses of a From header for CheckDMARC, as
// ParseHeaderAddresses does except that an unquoted display name is dropped for
// its angle-addr only when it holds no '@' at all.
//
// RFC 5322 allows white space around the '@' of an addr-spec (section 3.4.1
// only discourages it), so "ceo @ victim.example", "ceo @victim.example" and
// "ceo@ victim.example" are each the address ceo@victim.example to a reader
// that follows the grammar: Python's legacy parser reads all three so, and
// net/mail the last. Evaluating the angle-addr of
// "ceo @ victim.example <x@attacker.example>" passed DMARC on the attacker's
// domain while such a reader showed the victim's. Which words of a name a
// reader joins around an '@' cannot be told ("Jane @ Example Corp" is
// Jane@ExampleCorp to Python), so any '@' keeps the name, the header stays
// unparseable, and CheckDMARC junks it.
func parseFromForDMARC(value string) ([]*mail.Address, error) {
	return parseHeaderAddresses(value, func(name string) bool { return strings.Contains(name, "@") })
}

// holdsAddressToken reports whether a display name has a token with text on
// both sides of an '@'.
func holdsAddressToken(name string) bool {
	for _, word := range strings.Fields(name) {
		if at := strings.IndexByte(word, '@'); at > 0 && at < len(word)-1 {
			return true
		}
	}
	return false
}

// parseHeaderAddresses parses an address header strictly and, failing that,
// again from its first '<' with the display name before it dropped. There is
// no second parse when keepName says the name must not be dropped, nor when a
// '>' stands in front of that '<': it ends an address whose '<' is missing,
// which is the address a lenient reader takes ("Jane> <x@example.net>" is Jane
// to Python's legacy parser).
func parseHeaderAddresses(value string, keepName func(name string) bool) ([]*mail.Address, error) {
	addrs, err := headerAddressParser.ParseList(value)
	if err == nil {
		return addrs, nil
	}
	open := strings.IndexByte(value, '<')
	if open <= 0 || strings.IndexByte(value[:open], '>') >= 0 || keepName(value[:open]) {
		return nil, err
	}
	if addrs, retryErr := headerAddressParser.ParseList(value[open:]); retryErr == nil {
		return addrs, nil
	}
	return nil, err
}
