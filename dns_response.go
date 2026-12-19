package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// BuildDNSResponse builds a DNS response from records
func (dh *DNSHijacker) BuildDNSResponse(query *dns.Msg, records []DNSRecord) *dns.Msg {
	response := &dns.Msg{}
	response.SetReply(query)
	response.Authoritative = true

	if len(records) == 0 {
		// No records found, return NXDOMAIN
		response.SetRcode(query, dns.RcodeNameError)
		return response
	}

	// Get the question
	if len(query.Question) == 0 {
		return response
	}

	question := query.Question[0]

	// Build answer section
	for _, record := range records {
		for _, value := range record.Values {
			var rrHeader dns.RR_Header
			rrHeader.Name = question.Name
			rrHeader.Rrtype = question.Qtype
			rrHeader.Class = question.Qclass
			rrHeader.Ttl = record.TTL

			recordType := dns.TypeToString[question.Qtype]
			rr, err := buildRRValue(rrHeader, recordType, value)
			if err != nil {
				dh.logger.Warn("Skipping invalid record value", "type", recordType)
				continue
			}
			response.Answer = append(response.Answer, rr)
		}
	}

	return response
}

// normalizeDomainValue validates a configured domain value and returns it as a
// fully qualified name. miekg/dns refuses to pack record values that are not
// FQDN-terminated ("dns: domain must be fully qualified"), so CNAME and MX
// targets have to be normalized before they are put into a response.
func normalizeDomainValue(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty domain name")
	}
	if !dns.IsFqdn(value) {
		value = dns.Fqdn(value)
	}
	if _, ok := dns.IsDomainName(value); !ok {
		return "", fmt.Errorf("invalid domain name %q", value)
	}
	return value, nil
}

// maxTXTChunkLen is the maximum length of a single <character-string> in a TXT
// record (RFC 1035 section 3.3).
const maxTXTChunkLen = 255

// maxTXTRdataLen is the maximum total length of a TXT RDATA field, including
// the length byte of every <character-string>.
const maxTXTRdataLen = 65535

// splitTXTValue splits a TXT value into <character-string>s of at most
// maxTXTChunkLen bytes each. Long values (DKIM keys, SPF policies, ...) are
// carried as several strings inside a single TXT record, which is how resolvers
// expect them to be chunked. Multi-byte UTF-8 runes are never split.
func splitTXTValue(value string) ([]string, error) {
	chunks := make([]string, 0, len(value)/maxTXTChunkLen+1)
	remaining := value
	for len(remaining) > maxTXTChunkLen {
		cut := maxTXTChunkLen
		// remaining[cut] starts the next chunk; move the cut back if it would
		// split a multi-byte UTF-8 rune.
		for cut > 0 && !utf8.RuneStart(remaining[cut]) {
			cut--
		}
		if cut == 0 {
			cut = maxTXTChunkLen
		}
		chunks = append(chunks, remaining[:cut])
		remaining = remaining[cut:]
	}
	chunks = append(chunks, remaining)

	// RDATA is the payload plus one length byte per chunk.
	if rdataLen := len(value) + len(chunks); rdataLen > maxTXTRdataLen {
		return nil, fmt.Errorf("value needs %d bytes of RDATA, limit is %d", rdataLen, maxTXTRdataLen)
	}
	return chunks, nil
}

// parseMXValue parses an MX record value in "<preference> <host>" form.
func parseMXValue(value string) (uint16, string, error) {
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("expected \"<preference> <host>\", got %q", value)
	}
	preference, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("invalid preference %q: %v", parts[0], err)
	}
	host, err := normalizeDomainValue(parts[1])
	if err != nil {
		return 0, "", err
	}
	return uint16(preference), host, nil
}

// parseIP parses a string IPv4 address
func parseIP(ipStr string) (net.IP, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	return ip, nil
}

// parseIPv6 parses a string IPv6 address
func parseIPv6(ipStr string) (net.IP, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() != nil {
		return nil, fmt.Errorf("invalid IPv6 address: %s", ipStr)
	}
	return ip, nil
}
