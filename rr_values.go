package main

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// normalizeRecordValue validates one configured value and returns its canonical
// RDATA-only representation. TXT values deliberately retain the application's
// existing raw-text convention; the newly supported types use zone RDATA syntax.
func normalizeRecordValue(recordType, value string) (string, error) {
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	switch recordType {
	case "A":
		ip, err := parseIP(strings.TrimSpace(value))
		if err != nil {
			return "", err
		}
		return ip.String(), nil
	case "AAAA":
		ip, err := parseIPv6(strings.TrimSpace(value))
		if err != nil {
			return "", err
		}
		return ip.String(), nil
	case "CNAME":
		return normalizedLowerDomain(value)
	case "TXT":
		if _, err := splitTXTValue(value); err != nil {
			return "", err
		}
		return value, nil
	case "MX":
		preference, host, err := parseMXValue(value)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", preference, strings.ToLower(host)), nil
	case "NS", "PTR":
		return normalizedLowerDomain(value)
	case "SRV":
		rr, err := parseZoneRR(recordType, value)
		if err != nil {
			return "", err
		}
		srv := rr.(*dns.SRV)
		target, err := normalizedLowerDomain(srv.Target)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, target), nil
	case "CAA":
		rr, err := parseZoneRR(recordType, value)
		if err != nil {
			return "", err
		}
		return rrRDATA(rr), nil
	case "SVCB", "HTTPS":
		return normalizeSVCBValue(recordType, value)
	default:
		return "", fmt.Errorf("unsupported record type %q", recordType)
	}
}

func normalizedLowerDomain(value string) (string, error) {
	name, err := normalizeDomainValue(strings.ToLower(value))
	if err != nil {
		return "", err
	}
	return name, nil
}

func parseZoneRR(recordType, value string) (dns.RR, error) {
	rr, err := dns.NewRR(fmt.Sprintf(". 0 IN %s %s", recordType, strings.TrimSpace(value)))
	if err != nil {
		return nil, err
	}
	want := dns.StringToType[recordType]
	if rr.Header().Rrtype != want {
		return nil, fmt.Errorf("parsed %s as unexpected RR type %s", recordType, dns.TypeToString[rr.Header().Rrtype])
	}
	switch recordType {
	case "NS":
		if _, ok := rr.(*dns.NS); !ok {
			return nil, fmt.Errorf("unexpected NS representation")
		}
	case "PTR":
		if _, ok := rr.(*dns.PTR); !ok {
			return nil, fmt.Errorf("unexpected PTR representation")
		}
	case "SRV":
		if _, ok := rr.(*dns.SRV); !ok {
			return nil, fmt.Errorf("unexpected SRV representation")
		}
	case "CAA":
		if _, ok := rr.(*dns.CAA); !ok {
			return nil, fmt.Errorf("unexpected CAA representation")
		}
	case "SVCB":
		if _, ok := rr.(*dns.SVCB); !ok {
			return nil, fmt.Errorf("unexpected SVCB representation")
		}
	case "HTTPS":
		if _, ok := rr.(*dns.HTTPS); !ok {
			return nil, fmt.Errorf("unexpected HTTPS representation")
		}
	}
	return rr, nil
}

func normalizeSVCBValue(recordType, value string) (string, error) {
	priority, rest, ok := cutField(value)
	if !ok {
		return "", fmt.Errorf("expected priority, target and optional parameters")
	}
	target, params, ok := cutField(rest)
	if !ok {
		return "", fmt.Errorf("expected priority and target")
	}
	target, err := normalizedLowerDomain(target)
	if err != nil {
		return "", fmt.Errorf("invalid target: %w", err)
	}
	rr, err := parseZoneRR(recordType, strings.TrimSpace(priority+" "+target+" "+params))
	if err != nil {
		return "", err
	}
	var p uint16
	var values []dns.SVCBKeyValue
	if x, ok := rr.(*dns.SVCB); ok {
		p, values = x.Priority, x.Value
	} else if x, ok := rr.(*dns.HTTPS); ok {
		p, values = x.Priority, x.Value
	} else {
		return "", fmt.Errorf("unexpected %s representation", recordType)
	}
	if p == 0 && len(values) != 0 {
		return "", fmt.Errorf("alias mode (priority 0) must not contain parameters")
	}
	for i := 1; i < len(values); i++ {
		if values[i-1].Key() == values[i].Key() {
			return "", fmt.Errorf("duplicate SVCB parameter key %s", values[i].Key())
		}
		if values[i-1].Key() > values[i].Key() {
			return "", fmt.Errorf("SVCB parameter keys must be strictly increasing")
		}
	}
	if err := validateRRWire(rr); err != nil {
		return "", err
	}
	return rrRDATA(rr), nil
}

// cutField removes one ordinary (unquoted) whitespace-delimited field while
// leaving the remainder byte-for-byte intact for the zone parser.
func cutField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t\r\n")
	if s == "" {
		return "", "", false
	}
	i := strings.IndexAny(s, " \t\r\n")
	if i < 0 {
		return s, "", true
	}
	return s[:i], strings.TrimLeft(s[i:], " \t\r\n"), true
}

// rrRDATA extracts RDATA from RR.String by scanning the four fixed header
// tokens. It does not split RDATA, so quoted spaces and escapes remain intact.
func rrRDATA(rr dns.RR) string {
	s := rr.String()
	for i := 0; i < 4; i++ {
		_, next, ok := cutField(s)
		if !ok {
			return ""
		}
		s = next
	}
	return s
}

func validateRRWire(rr dns.RR) error {
	buf := make([]byte, dns.Len(rr))
	if _, err := dns.PackRR(rr, buf, 0, nil, false); err != nil {
		return fmt.Errorf("invalid RR wire data: %w", err)
	}
	return nil
}

// buildRRValue constructs an RR using the supplied complete response header.
func buildRRValue(header dns.RR_Header, recordType, value string) (dns.RR, error) {
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	normalized, err := normalizeRecordValue(recordType, value)
	if err != nil {
		return nil, err
	}
	var rr dns.RR
	switch recordType {
	case "A":
		ip, _ := parseIP(normalized)
		rr = &dns.A{A: ip}
	case "AAAA":
		ip, _ := parseIPv6(normalized)
		rr = &dns.AAAA{AAAA: ip}
	case "CNAME":
		rr = &dns.CNAME{Target: normalized}
	case "TXT":
		chunks, _ := splitTXTValue(normalized)
		rr = &dns.TXT{Txt: chunks}
	case "MX":
		preference, host, _ := parseMXValue(normalized)
		rr = &dns.MX{Preference: preference, Mx: host}
	default:
		rr, err = parseZoneRR(recordType, normalized)
		if err != nil {
			return nil, err
		}
	}
	header.Rrtype = dns.StringToType[recordType]
	*rr.Header() = header
	if err := validateRRWire(rr); err != nil {
		return nil, err
	}
	return rr, nil
}
