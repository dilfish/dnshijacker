package main

import (
	"fmt"
	"strings"
)

// validateDNSRecord validates and normalizes a record. TTL zero is preserved;
// callers that need a default TTL must apply their own policy.
func validateDNSRecord(record *DNSRecord) error {
	if record == nil {
		return fmt.Errorf("DNS record must not be nil")
	}
	name, err := normalizeDomainValue(strings.ToLower(strings.TrimSpace(record.Name)))
	if err != nil {
		return fmt.Errorf("invalid record name: %w", err)
	}
	recordType := strings.ToUpper(strings.TrimSpace(record.Type))
	switch recordType {
	case "A", "AAAA", "CNAME", "TXT", "MX":
	default:
		return fmt.Errorf("unsupported record type %q; expected A, AAAA, CNAME, TXT or MX", recordType)
	}
	if record.TTL > 2147483647 {
		return fmt.Errorf("TTL must not exceed 2147483647")
	}
	if len(record.Values) == 0 || len(record.Values) > 256 {
		return fmt.Errorf("values must contain between 1 and 256 entries")
	}
	if recordType == "CNAME" && len(record.Values) != 1 {
		return fmt.Errorf("CNAME must contain exactly one value")
	}
	values := make([]string, len(record.Values))
	seen := make(map[string]bool, len(values))
	for i, value := range record.Values {
		if len(value) > 65535 {
			return fmt.Errorf("%s value %d exceeds 65535 bytes", recordType, i+1)
		}
		switch recordType {
		case "A":
			ip, parseErr := parseIP(strings.TrimSpace(value))
			err = parseErr
			if err == nil {
				value = ip.String()
			}
		case "AAAA":
			ip, parseErr := parseIPv6(strings.TrimSpace(value))
			err = parseErr
			if err == nil {
				value = ip.String()
			}
		case "CNAME":
			value, err = normalizeDomainValue(strings.ToLower(value))
		case "TXT":
			_, err = splitTXTValue(value)
		case "MX":
			preference, host, parseErr := parseMXValue(value)
			err = parseErr
			if err == nil {
				value = fmt.Sprintf("%d %s", preference, strings.ToLower(host))
			}
		}
		if err != nil {
			return fmt.Errorf("invalid %s value %d: %w", recordType, i+1, err)
		}
		if seen[value] {
			return fmt.Errorf("duplicate %s value at entry %d", recordType, i+1)
		}
		seen[value] = true
		values[i] = value
	}
	// Only publish normalized fields once the complete record is valid.
	record.Name = strings.TrimSuffix(name, ".")
	if name == "." {
		record.Name = "."
	}
	record.Type = recordType
	record.Values = values
	return nil
}

// validateRecordSet checks records using their normalized names and types,
// independently of lookup map keys. It does not modify the supplied records.
func validateRecordSet(records map[string][]DNSRecord) error {
	type ownerState struct {
		hasCNAME bool
		hasOther bool
		values   map[string]map[string]bool
	}
	owners := make(map[string]*ownerState)
	total := 0
	for key, entries := range records {
		for i, record := range entries {
			total += len(record.Values)
			if total > 10000 {
				return fmt.Errorf("record set must not exceed 10000 total values")
			}
			if err := validateDNSRecord(&record); err != nil {
				return fmt.Errorf("record %q entry %d: %w", key, i+1, err)
			}
			owner := owners[record.Name]
			if owner == nil {
				owner = &ownerState{values: make(map[string]map[string]bool)}
				owners[record.Name] = owner
			}
			if record.Type == "CNAME" {
				if owner.hasCNAME {
					return fmt.Errorf("name %q must have only one CNAME target across all records", record.Name)
				}
				owner.hasCNAME = true
			} else {
				owner.hasOther = true
			}
			if owner.hasCNAME && owner.hasOther {
				return fmt.Errorf("name %q: CNAME cannot coexist with other record types", record.Name)
			}
			seen := owner.values[record.Type]
			if seen == nil {
				seen = make(map[string]bool)
				owner.values[record.Type] = seen
			}
			for _, value := range record.Values {
				if seen[value] {
					return fmt.Errorf("name %q: duplicate %s value across records", record.Name, record.Type)
				}
				seen[value] = true
			}
		}
	}
	return nil
}
