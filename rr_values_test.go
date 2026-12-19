package main

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestNormalizeNewRecordValues(t *testing.T) {
	tests := []struct{ typ, in, want string }{
		{"NS", " Ns1.Example.COM ", "ns1.example.com."},
		{"PTR", " Host.Example.COM", "host.example.com."},
		{"SRV", "0010 0005 00443 Service.Example.COM", "10 5 443 service.example.com."},
		{"CAA", `0 issue "letsencrypt.org; validationmethods=dns-01"`, `0 issue "letsencrypt.org; validationmethods=dns-01"`},
		{"SVCB", `1 Svc.Example alpn="h2,h3" port=8443`, `1 svc.example. alpn="h2,h3" port="8443"`},
		{"HTTPS", `1 Svc.Example ipv4hint=192.0.2.1,192.0.2.2`, `1 svc.example. ipv4hint="192.0.2.1,192.0.2.2"`},
		{"HTTPS", `0 Alias.Example`, `0 alias.example.`},
	}
	for _, tc := range tests {
		t.Run(tc.typ+tc.in, func(t *testing.T) {
			got, err := normalizeRecordValue(tc.typ, tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if _, err := dns.NewRR(". 0 IN " + tc.typ + " " + got); err != nil {
				t.Fatalf("normalized RDATA does not parse: %v", err)
			}
		})
	}
}

func TestNormalizeNewRecordValueErrors(t *testing.T) {
	tests := []struct{ typ, value, want string }{
		{"NS", "bad..name", "domain"},
		{"PTR", "", "empty"},
		{"SRV", "1 2 target.example", "bad"},
		{"CAA", `256 issue "ca.example"`, "bad"},
		{"SVCB", `0 alias.example alpn=h2`, "alias mode"},
		{"HTTPS", `1 svc.example port=443 alpn=h2`, "strictly increasing"},
		{"HTTPS", `1 svc.example alpn=h2 alpn=h3`, "duplicate"},
		{"SVCB", `1 bad..target alpn=h2`, "target"},
	}
	for _, tc := range tests {
		t.Run(tc.typ+tc.value, func(t *testing.T) {
			_, err := normalizeRecordValue(tc.typ, tc.value)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestBuildRRValueHeaderAndWireRoundTrip(t *testing.T) {
	header := dns.RR_Header{Name: "owner.example.", Rrtype: dns.TypeA, Class: dns.ClassCHAOS, Ttl: 1234}
	tests := []struct{ typ, value string }{
		{"NS", "ns.example"}, {"PTR", "host.example"},
		{"SRV", "10 20 443 target.example"}, {"CAA", `0 issue "ca example"`},
		{"SVCB", `1 svc.example alpn=h2 port=443`},
		{"HTTPS", `1 svc.example alpn=h3 ipv6hint=2001:db8::1`},
	}
	for _, tc := range tests {
		t.Run(tc.typ, func(t *testing.T) {
			rr, err := buildRRValue(header, tc.typ, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if rr.Header().Name != header.Name || rr.Header().Class != header.Class || rr.Header().Ttl != header.Ttl || rr.Header().Rrtype != dns.StringToType[tc.typ] {
				t.Fatalf("wrong header: %#v", rr.Header())
			}
			msg := &dns.Msg{Answer: []dns.RR{rr}}
			wire, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			var unpacked dns.Msg
			if err := unpacked.Unpack(wire); err != nil {
				t.Fatal(err)
			}
			if len(unpacked.Answer) != 1 || unpacked.Answer[0].Header().Rrtype != dns.StringToType[tc.typ] {
				t.Fatalf("bad round trip: %#v", unpacked.Answer)
			}
		})
	}
}

func TestValidateDNSRecordNewTypesAndMultipleSVCB(t *testing.T) {
	r := DNSRecord{Name: "Example.COM", Type: "https", Values: []string{"1 a.example alpn=h2", "2 b.example port=443"}}
	if err := validateDNSRecord(&r); err != nil {
		t.Fatal(err)
	}
	if r.Type != "HTTPS" || len(r.Values) != 2 {
		t.Fatalf("unexpected normalization: %#v", r)
	}
}

func TestBuildDNSResponseNewTypes(t *testing.T) {
	tests := []struct {
		typ   uint16
		value string
		check func(dns.RR) bool
	}{
		{dns.TypeNS, "ns.example", func(rr dns.RR) bool { x, ok := rr.(*dns.NS); return ok && x.Ns == "ns.example." }},
		{dns.TypePTR, "host.example", func(rr dns.RR) bool { x, ok := rr.(*dns.PTR); return ok && x.Ptr == "host.example." }},
		{dns.TypeSRV, "10 5 443 service.example", func(rr dns.RR) bool {
			x, ok := rr.(*dns.SRV)
			return ok && x.Priority == 10 && x.Weight == 5 && x.Port == 443 && x.Target == "service.example."
		}},
		{dns.TypeCAA, `0 issue "letsencrypt.org"`, func(rr dns.RR) bool {
			x, ok := rr.(*dns.CAA)
			return ok && x.Flag == 0 && x.Tag == "issue" && x.Value == "letsencrypt.org"
		}},
		{dns.TypeSVCB, `1 svc.example alpn=h2 port=443`, func(rr dns.RR) bool { _, ok := rr.(*dns.SVCB); return ok }},
		{dns.TypeHTTPS, `1 svc.example alpn=h3 ipv4hint=192.0.2.1`, func(rr dns.RR) bool { _, ok := rr.(*dns.HTTPS); return ok }},
	}
	dh := newTestHijacker()
	for _, tc := range tests {
		t.Run(dns.TypeToString[tc.typ], func(t *testing.T) {
			query := makeDNSQuery("owner.example", tc.typ)
			response := dh.BuildDNSResponse(query, []DNSRecord{{Name: "owner.example", Type: dns.TypeToString[tc.typ], TTL: 123, Values: []string{tc.value}}})
			if len(response.Answer) != 1 || response.Answer[0].Header().Ttl != 123 || !tc.check(response.Answer[0]) {
				t.Fatalf("unexpected answer: %v", response.Answer)
			}
			wire, err := response.Pack()
			if err != nil {
				t.Fatal(err)
			}
			var unpacked dns.Msg
			if err := unpacked.Unpack(wire); err != nil || len(unpacked.Answer) != 1 {
				t.Fatalf("wire round trip failed: %v", err)
			}
		})
	}
}
