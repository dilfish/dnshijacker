package main

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestValidateDNSRecordNormalization(t *testing.T) {
	for _, tc := range []struct {
		typ, input, want string
	}{
		{" a ", " 192.0.2.1 ", "192.0.2.1"},
		{" aaaa ", " 2001:0DB8:0:0::1 ", "2001:db8::1"},
		{" cname ", " Target.Example.COM ", "target.example.com."},
		{" mx ", " 00010\tMAIL.Example.COM. ", "10 mail.example.com."},
		{" txt ", "  Case Sensitive TXT  ", "  Case Sensitive TXT  "},
		{"TXT", "", ""},
	} {
		t.Run(tc.typ+tc.input, func(t *testing.T) {
			record := DNSRecord{Name: " Example.COM. ", Type: tc.typ, Values: []string{tc.input}}
			if err := validateDNSRecord(&record); err != nil {
				t.Fatal(err)
			}
			want := DNSRecord{Name: "example.com", Type: strings.ToUpper(strings.TrimSpace(tc.typ)), Values: []string{tc.want}}
			if !reflect.DeepEqual(record, want) {
				t.Fatalf("got %#v, want %#v (including unchanged TTL zero)", record, want)
			}
			if err := validateDNSRecord(&record); err != nil || !reflect.DeepEqual(record, want) {
				t.Fatalf("normalization is not idempotent: %#v, %v", record, err)
			}
		})
	}
}

func TestValidateDNSRecordErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*DNSRecord)
		want string
	}{
		{"empty name", func(r *DNSRecord) { r.Name = "  " }, "name"},
		{"invalid name", func(r *DNSRecord) { r.Name = "bad..example" }, "name"},
		{"long label", func(r *DNSRecord) { r.Name = strings.Repeat("a", 64) + ".com" }, "name"},
		{"unsupported type", func(r *DNSRecord) { r.Type = "SOA" }, "type"},
		{"missing type", func(r *DNSRecord) { r.Type = " " }, "type"},
		{"TTL overflow", func(r *DNSRecord) { r.TTL = 2147483648 }, "TTL"},
		{"no values", func(r *DNSRecord) { r.Values = nil }, "values"},
		{"too many values", func(r *DNSRecord) { r.Values = make([]string, 257) }, "256"},
		{"oversized value", func(r *DNSRecord) { r.Values = []string{strings.Repeat("x", 65536)} }, "65535"},
		{"invalid IPv4", func(r *DNSRecord) { r.Values = []string{"999.0.0.1"} }, "A value 1"},
		{"IPv6 as A", func(r *DNSRecord) { r.Values = []string{"2001:db8::1"} }, "A value 1"},
		{"IPv4 as AAAA", func(r *DNSRecord) { r.Type = "AAAA" }, "AAAA value 1"},
		{"mapped IPv4 as AAAA", func(r *DNSRecord) { r.Type = "AAAA"; r.Values = []string{"::ffff:192.0.2.1"} }, "AAAA value 1"},
		{"invalid CNAME", func(r *DNSRecord) { r.Type = "CNAME"; r.Values = []string{"bad..name"} }, "CNAME value 1"},
		{"multiple CNAME targets", func(r *DNSRecord) { r.Type = "CNAME"; r.Values = []string{"a.example", "b.example"} }, "exactly one"},
		{"bad MX format", func(r *DNSRecord) { r.Type = "MX"; r.Values = []string{"mail.example"} }, "MX value 1"},
		{"bad MX preference", func(r *DNSRecord) { r.Type = "MX"; r.Values = []string{"65536 mail.example"} }, "preference"},
		{"bad MX host", func(r *DNSRecord) { r.Type = "MX"; r.Values = []string{"10 bad..name"} }, "MX value 1"},
		{"TXT RDATA overflow", func(r *DNSRecord) { r.Type = "TXT"; r.Values = []string{strings.Repeat("x", 65535)} }, "RDATA"},
		{"duplicate A", func(r *DNSRecord) { r.Values = []string{"192.0.2.1", " 192.0.2.1 "} }, "duplicate"},
		{"duplicate AAAA", func(r *DNSRecord) { r.Type = "AAAA"; r.Values = []string{"2001:DB8::1", "2001:0db8:0:0::1"} }, "duplicate"},
		{"duplicate MX", func(r *DNSRecord) { r.Type = "MX"; r.Values = []string{"010 MAIL.example", "10 mail.example."} }, "duplicate"},
		{"duplicate TXT", func(r *DNSRecord) { r.Type = "TXT"; r.Values = []string{"text", "text"} }, "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := DNSRecord{Name: "Example.COM.", Type: "A", Values: []string{"192.0.2.1"}}
			tc.edit(&r)
			original := r
			original.Values = append([]string(nil), r.Values...)
			err := validateDNSRecord(&r)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
			if !reflect.DeepEqual(r, original) {
				t.Fatal("invalid record was modified")
			}
		})
	}
	if err := validateDNSRecord(nil); err == nil {
		t.Fatal("nil record accepted")
	}
}

func TestValidateDNSRecordLimits(t *testing.T) {
	values := make([]string, 256)
	for i := range values {
		values[i] = fmt.Sprintf("value-%d", i)
	}
	r := DNSRecord{Name: "example.com", Type: "TXT", TTL: 2147483647, Values: values}
	if err := validateDNSRecord(&r); err != nil {
		t.Fatal(err)
	}
	// 65279 payload bytes plus 256 chunk length bytes fit exactly in RDATA.
	r.Values = []string{strings.Repeat("x", 65279)}
	if err := validateDNSRecord(&r); err != nil {
		t.Fatal(err)
	}
	r.Values = []string{strings.Repeat("x", 65280)}
	if err := validateDNSRecord(&r); err == nil {
		t.Fatal("TXT exceeding the RDATA boundary accepted")
	}
	r.Values = []string{"text", "Text", " text"}
	if err := validateDNSRecord(&r); err != nil {
		t.Fatalf("distinct TXT content must be preserved: %v", err)
	}
}

func TestValidateRecordSetConflicts(t *testing.T) {
	for _, tc := range []struct {
		name, typ, first, second, want string
	}{
		{"different CNAME targets", "CNAME", "one.example", "two.example", "only one CNAME"},
		{"duplicate CNAME targets", "CNAME", "ONE.example", "one.example.", "only one CNAME"},
		{"duplicate A", "A", "192.0.2.1", " 192.0.2.1 ", "duplicate A"},
		{"duplicate AAAA", "AAAA", "2001:db8::1", "2001:0DB8:0:0::1", "duplicate AAAA"},
		{"duplicate MX", "MX", "010 MAIL.example", "10 mail.example.", "duplicate MX"},
		{"duplicate TXT", "TXT", "text", "text", "duplicate TXT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := map[string][]DNSRecord{
				"first":  {{Name: " EXAMPLE.com. ", Type: strings.ToLower(tc.typ), Values: []string{tc.first}}},
				"second": {{Name: "example.com", Type: tc.typ, TTL: 300, Values: []string{tc.second}}},
			}
			if err := validateRecordSet(records); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	for _, typ := range []string{"A", "AAAA", "TXT", "MX"} {
		value := map[string]string{"A": "192.0.2.1", "AAAA": "2001:db8::1", "TXT": "text", "MX": "10 mail.example"}[typ]
		for _, reverse := range []bool{false, true} {
			records := []DNSRecord{
				{Name: "Example.COM.", Type: "CNAME", Values: []string{"target.example"}},
				{Name: "example.com", Type: typ, Values: []string{value}},
			}
			if reverse {
				records[0], records[1] = records[1], records[0]
			}
			if err := validateRecordSet(map[string][]DNSRecord{"same-key": records}); err == nil || !strings.Contains(err.Error(), "coexist") {
				t.Fatalf("%s reverse=%v: got %v", typ, reverse, err)
			}
		}
	}
}

func TestValidateRecordSetValidAndUnmodified(t *testing.T) {
	records := map[string][]DNSRecord{"arbitrary-key": {
		{Name: " EXAMPLE.com. ", Type: " a ", Values: []string{" 192.0.2.1 "}},
		{Name: "example.com", Type: "A", Values: []string{"192.0.2.2"}},
		{Name: "example.com", Type: "TXT", Values: []string{"192.0.2.1"}},
		{Name: "other.example", Type: "A", Values: []string{"192.0.2.1"}},
		{Name: "alias.example", Type: "CNAME", Values: []string{"example.com"}},
	}}
	if err := validateRecordSet(records); err != nil {
		t.Fatal(err)
	}
	if r := records["arbitrary-key"][0]; r.Name != " EXAMPLE.com. " || r.Type != " a " || r.Values[0] != " 192.0.2.1 " {
		t.Fatalf("record set validation modified input: %#v", r)
	}
	if err := validateRecordSet(nil); err != nil {
		t.Fatal(err)
	}
	if err := validateRecordSet(map[string][]DNSRecord{"invalid": {{Name: "bad..name"}}}); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected contextual invalid record error, got %v", err)
	}
}

func TestValidateRecordSetTotalValueLimit(t *testing.T) {
	records := make(map[string][]DNSRecord)
	for i := 0; i < 40; i++ {
		values := make([]string, 250)
		for j := range values {
			values[j] = fmt.Sprintf("%d-%d", i, j)
		}
		records[fmt.Sprint(i)] = []DNSRecord{{Name: "example.com", Type: "TXT", Values: values}}
	}
	if err := validateRecordSet(records); err != nil {
		t.Fatalf("10000 values rejected: %v", err)
	}
	records["extra"] = []DNSRecord{{Name: "other.example", Type: "TXT", Values: []string{"extra"}}}
	if err := validateRecordSet(records); err == nil || !strings.Contains(err.Error(), "10000") {
		t.Fatalf("expected total value limit error, got %v", err)
	}
}
