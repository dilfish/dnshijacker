package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
)

func TestDNSCacheControl(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*dns.Msg)
		want   string
	}{
		{"positive", func(*dns.Msg) {}, "max-age=600"},
		{"zero TTL", func(m *dns.Msg) { m.Answer[0].Header().Ttl = 0 }, "no-store"},
		{"high bit TTL", func(m *dns.Msg) { m.Answer[0].Header().Ttl = 1 << 31 }, "no-store"},
		{"error", func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }, "no-store"},
		{"format error", func(m *dns.Msg) { m.Rcode = dns.RcodeFormatError }, "no-store"},
		{"truncated", func(m *dns.Msg) { m.Truncated = true }, "no-store"},
		{"empty", func(m *dns.Msg) { m.Answer = nil }, "no-store"},
		{"negative with SOA", func(m *dns.Msg) {
			m.Answer = nil
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Ttl: 60}, Minttl: 30}}
		}, "no-store"},
		{"CNAME minimum", func(m *dns.Msg) {
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: "alias.example.", Rrtype: dns.TypeCNAME, Ttl: 20}, Target: "example."})
		}, "max-age=20"},
		{"authority minimum", func(m *dns.Msg) {
			m.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeNS, Ttl: 15}, Ns: "ns.example."}}
		}, "max-age=15"},
		{"additional minimum", func(m *dns.Msg) {
			m.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "ns.example.", Rrtype: dns.TypeA, Ttl: 10}, A: net.ParseIP("192.0.2.2")}}
		}, "max-age=10"},
		{"ignore OPT", func(m *dns.Msg) { m.SetEdns0(1232, false) }, "max-age=600"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(dns.Msg)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeA, Ttl: 600}, A: net.ParseIP("192.0.2.1")}}
			tc.modify(m)
			if got := dnsCacheControl(m); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestHandlerCacheHeaders(t *testing.T) {
	dh := newTestHijacker()
	for _, record := range []DNSRecord{
		{Name: "alias.example", Type: "CNAME", TTL: 20, Values: []string{"target.example"}},
		{Name: "target.example", Type: "A", TTL: 600, Values: []string{"192.0.2.1"}},
	} {
		if err := dh.AddRecord(record); err != nil {
			t.Fatal(err)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		wire, _ := makeDNSQuery("alias.example", dns.TypeA).Pack()
		url := "/dns-query"
		var body io.Reader
		if method == http.MethodGet {
			url += "?dns=" + base64URLEncode(wire)
		} else {
			body = bytes.NewReader(wire)
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, url, body)
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/dns-message")
		}
		dh.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "max-age=20" {
			t.Fatalf("%s: %d %s", method, w.Code, w.Header().Get("Cache-Control"))
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			t.Error(err)
			return
		}
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		wire, _ = m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer upstream.Close()
	dh.dnsApi = upstream.URL
	wire, _ := makeDNSQuery("missing.example", dns.TypeA).Pack()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	dh.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("negative response is cacheable")
	}
}
