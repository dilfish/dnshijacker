package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/miekg/dns"
)

func makeDNSQuery(domain string, qtype uint16) *dns.Msg {
	m := &dns.Msg{}
	m.SetQuestion(dns.Fqdn(domain), qtype)
	return m
}

func newTestHijacker() *DNSHijacker {
	return NewDNSHijacker(log.New(io.Discard, "", 0))
}

func TestHealthCheckHandler(t *testing.T) {
	req, err := http.NewRequest("GET", "/health", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(healthCheckHandler)

	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	expected := `{"status":"ok","service":"DNS over HTTP"}`
	if rr.Body.String() != expected {
		t.Errorf("handler returned unexpected body: got %v want %v",
			rr.Body.String(), expected)
	}
}

func TestDNSQueryHandlerCORS(t *testing.T) {
	logger := log.New(os.Stdout, "[Test] ", log.LstdFlags)
	hijacker := NewDNSHijacker(logger)

	req, err := http.NewRequest("OPTIONS", "/dns-query", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	hijacker.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	if origin := rr.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
		t.Errorf("CORS header not set correctly: got %v want *", origin)
	}
}

func TestExtractDNSQueryFromGET(t *testing.T) {
	// Test with valid base64url encoded DNS query
	// This is a simple DNS query for "example.com" in base64url format
	validQuery := "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"

	req, err := http.NewRequest("GET", "/dns-query?dns="+validQuery, nil)
	if err != nil {
		t.Fatal(err)
	}

	dnsQuery, err := extractDNSQueryFromGET(req)
	if err != nil {
		t.Errorf("failed to extract DNS query: %v", err)
	}

	if len(dnsQuery) == 0 {
		t.Errorf("extracted DNS query is empty")
	}
}

func TestExtractDNSQueryFromGETMissing(t *testing.T) {
	req, err := http.NewRequest("GET", "/dns-query", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = extractDNSQueryFromGET(req)
	if err == nil {
		t.Errorf("expected error when dns parameter is missing")
	}
}

func TestDNSQueryHandlerInvalidMethod(t *testing.T) {
	logger := log.New(os.Stdout, "[Test] ", log.LstdFlags)
	hijacker := NewDNSHijacker(logger)

	req, err := http.NewRequest("DELETE", "/dns-query", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	hijacker.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusMethodNotAllowed {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusMethodNotAllowed)
	}
}

func TestDNSQueryHandlerEmptyBody(t *testing.T) {
	logger := log.New(os.Stdout, "[Test] ", log.LstdFlags)
	hijacker := NewDNSHijacker(logger)

	req, err := http.NewRequest("POST", "/dns-query", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/dns-message")

	rr := httptest.NewRecorder()
	hijacker.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusBadRequest {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusBadRequest)
	}
}

func TestForwardToGoogleDNS(t *testing.T) {
	var capturedBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST method, got %v", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("expected Content-Type 'application/dns-message', got %v", ct)
		}
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Error("expected non-empty DNS query in request body")
		}
		capturedBody = body

		query := &dns.Msg{}
		if err := query.Unpack(body); err != nil {
			t.Errorf("failed to unpack forwarded query: %v", err)
		}
		reply := new(dns.Msg)
		reply.SetReply(query)
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("93.184.216.34"),
		})
		data, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(data)
	}))
	defer server.Close()

	dh := newTestHijacker()
	dh.dnsApi = server.URL

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	resp, err := dh.forwardToGoogleDNS(wire)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("expected success rcode, got %d", resp.Rcode)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	if _, ok := resp.Answer[0].(*dns.A); !ok {
		t.Fatalf("expected A record, got %T", resp.Answer[0])
	}
	if len(capturedBody) == 0 {
		t.Error("expected forwarded body to be captured")
	}
}

func TestForwardToGoogleDNSUsesConfiguredAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	dh := newTestHijacker()
	dh.dnsApi = server.URL

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	if _, err := dh.forwardToGoogleDNS(wire); err == nil {
		t.Error("expected error when upstream returns non-200 status")
	}
}

func TestForwardToGoogleDNSInvalidResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write([]byte("not a dns message"))
	}))
	defer server.Close()

	dh := newTestHijacker()
	dh.dnsApi = server.URL

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	if _, err := dh.forwardToGoogleDNS(wire); err == nil {
		t.Error("expected error when upstream returns invalid DNS data")
	}
}

func TestParseIP(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"valid ipv4", "192.168.1.1", "192.168.1.1", false},
		{"valid localhost", "127.0.0.1", "127.0.0.1", false},
		{"valid zero", "0.0.0.0", "0.0.0.0", false},
		{"too few octets", "1.2.3", "", true},
		{"too many octets", "1.2.3.4.5", "", true},
		{"octet out of range", "999.1.1.1", "", true},
		{"non-numeric", "abc.def.ghi.jkl", "", true},
		{"empty string", "", "", true},
		{"ipv6 address", "2001:db8::1", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseIP(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseIP(%q) expected error, got nil", tt.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseIP(%q) unexpected error: %v", tt.input, err)
			}
			if got.String() != tt.want {
				t.Errorf("parseIP(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseIPv6(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"valid ipv6", "2001:db8::1", "2001:db8::1", false},
		{"valid full form", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", false},
		{"valid loopback", "::1", "::1", false},
		{"valid all zeros", "::", "::", false},
		{"ipv4 address", "192.168.1.1", "", true},
		{"invalid hex", "gggg::1", "", true},
		{"too many groups", "1:2:3:4:5:6:7:8:9", "", true},
		{"empty string", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseIPv6(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseIPv6(%q) expected error, got nil", tt.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseIPv6(%q) unexpected error: %v", tt.input, err)
			}
			if got.String() != tt.want {
				t.Errorf("parseIPv6(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseDNSQuery(t *testing.T) {
	dh := newTestHijacker()

	wire, err := makeDNSQuery("example.com", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}

	msg, err := dh.ParseDNSQuery(wire)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msg.Question) != 1 {
		t.Fatalf("expected 1 question, got %d", len(msg.Question))
	}
	if msg.Question[0].Name != "example.com." {
		t.Errorf("unexpected question name: %q", msg.Question[0].Name)
	}
	if msg.Question[0].Qtype != dns.TypeA {
		t.Errorf("unexpected question type: %d", msg.Question[0].Qtype)
	}
}

func TestParseDNSQueryInvalidData(t *testing.T) {
	dh := newTestHijacker()
	if _, err := dh.ParseDNSQuery([]byte("not a dns query")); err == nil {
		t.Error("expected error for invalid wire data")
	}
}

func TestAddRecordAndGetRecords(t *testing.T) {
	dh := newTestHijacker()

	dh.AddRecord(DNSRecord{Name: "Example.COM", Type: "a", TTL: 300, Values: []string{"1.2.3.4"}})

	records := dh.GetRecords("example.com", "A")
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	if len(dh.GetRecords("example.com", "AAAA")) != 0 {
		t.Error("expected no AAAA records")
	}
	if len(dh.GetRecords("other.com", "A")) != 0 {
		t.Error("expected no records for other.com")
	}
}

func TestDeleteRecordByNameAndType(t *testing.T) {
	dh := newTestHijacker()
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", TTL: 300, Values: []string{"1.2.3.4"}})

	if !dh.DeleteRecordByNameAndType("EXAMPLE.com.", "a") {
		t.Error("expected deletion of existing record to succeed")
	}
	if len(dh.GetRecords("example.com", "A")) != 0 {
		t.Error("expected record to be removed")
	}
	if dh.DeleteRecordByNameAndType("example.com", "A") {
		t.Error("expected deletion of missing record to fail")
	}
}

func TestLoadConfig(t *testing.T) {
	t.Run("valid config with custom dnsApi", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		config := `{"dnsApi":"https://test.example/dns-query","records":[{"name":"example.com","type":"A","ttl":300,"values":["1.2.3.4"]}]}`
		if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}

		dh := newTestHijacker()
		if err := dh.LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dh.dnsApi != "https://test.example/dns-query" {
			t.Errorf("expected custom dnsApi, got %q", dh.dnsApi)
		}
		records := dh.GetRecords("example.com", "A")
		if len(records) != 1 {
			t.Fatalf("expected 1 record, got %d", len(records))
		}
	})

	t.Run("missing dnsApi uses default", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"records":[]}`), 0o644); err != nil {
			t.Fatal(err)
		}

		dh := newTestHijacker()
		if err := dh.LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dh.dnsApi != "https://dns.google/dns-query" {
			t.Errorf("expected default dnsApi, got %q", dh.dnsApi)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		dh := newTestHijacker()
		if err := dh.LoadConfig("/nonexistent/config.json"); err == nil {
			t.Error("expected error for missing file")
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{invalid`), 0o644); err != nil {
			t.Fatal(err)
		}
		dh := newTestHijacker()
		if err := dh.LoadConfig(path); err == nil {
			t.Error("expected error for invalid json")
		}
	})
}

func TestBuildDNSResponseA(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeA)
	records := []DNSRecord{{Name: "example.com", Type: "A", TTL: 300, Values: []string{"192.168.1.1", "192.168.1.2"}}}

	resp := dh.BuildDNSResponse(query, records)
	if resp.Authoritative != true {
		t.Error("expected authoritative response")
	}
	if len(resp.Answer) != 2 {
		t.Fatalf("expected 2 answers, got %d", len(resp.Answer))
	}
	for i, want := range []string{"192.168.1.1", "192.168.1.2"} {
		a, ok := resp.Answer[i].(*dns.A)
		if !ok {
			t.Fatalf("expected A record, got %T", resp.Answer[i])
		}
		if a.A.String() != want {
			t.Errorf("expected %s, got %s", want, a.A.String())
		}
		if a.Hdr.Ttl != 300 {
			t.Errorf("expected TTL 300, got %d", a.Hdr.Ttl)
		}
		if a.Hdr.Name != "example.com." {
			t.Errorf("unexpected record name: %q", a.Hdr.Name)
		}
	}
}

func TestBuildDNSResponseSkipsInvalidAValue(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeA)
	records := []DNSRecord{{Name: "example.com", Type: "A", TTL: 300, Values: []string{"999.1.1.1", "10.0.0.1"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	a := resp.Answer[0].(*dns.A)
	if a.A.String() != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", a.A.String())
	}
}

func TestBuildDNSResponseAAAA(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeAAAA)
	records := []DNSRecord{{Name: "example.com", Type: "AAAA", TTL: 300, Values: []string{"2001:db8::1"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	aaaa, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("expected AAAA record, got %T", resp.Answer[0])
	}
	if aaaa.AAAA.String() != "2001:db8::1" {
		t.Errorf("expected 2001:db8::1, got %s", aaaa.AAAA.String())
	}
}

func TestBuildDNSResponseCNAME(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("redirect.example.com", dns.TypeCNAME)
	records := []DNSRecord{{Name: "redirect.example.com", Type: "CNAME", TTL: 300, Values: []string{"example.com"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	cname, ok := resp.Answer[0].(*dns.CNAME)
	if !ok {
		t.Fatalf("expected CNAME record, got %T", resp.Answer[0])
	}
	// Configured targets are normalized to FQDN so that the response can be packed.
	if cname.Target != "example.com." {
		t.Errorf("expected target example.com., got %q", cname.Target)
	}

	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response with CNAME target %q must be packable: %v", cname.Target, err)
	}
}

func TestBuildDNSResponseSkipsInvalidCNAMEValue(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("redirect.example.com", dns.TypeCNAME)
	records := []DNSRecord{{Name: "redirect.example.com", Type: "CNAME", TTL: 300, Values: []string{"bad..name", ""}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 0 {
		t.Fatalf("expected invalid CNAME values to be skipped, got %d answers", len(resp.Answer))
	}
	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response must stay packable: %v", err)
	}
}

func TestBuildDNSResponseTXT(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeTXT)
	records := []DNSRecord{{Name: "example.com", Type: "TXT", TTL: 300, Values: []string{"hello world"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", resp.Answer[0])
	}
	if len(txt.Txt) != 1 || txt.Txt[0] != "hello world" {
		t.Errorf("unexpected TXT content: %v", txt.Txt)
	}
}

func TestSplitTXTValue(t *testing.T) {
	utf8Boundary := strings.Repeat("a", 254) + "中"

	tests := []struct {
		name       string
		value      string
		wantChunks int
		wantErr    bool
	}{
		{"empty", "", 1, false},
		{"short", "hello world", 1, false},
		{"exactly 255 bytes", strings.Repeat("a", maxTXTChunkLen), 1, false},
		{"256 bytes", strings.Repeat("a", 256), 2, false},
		{"300 bytes", strings.Repeat("a", 300), 2, false},
		{"510 bytes", strings.Repeat("a", 510), 2, false},
		{"511 bytes", strings.Repeat("a", 511), 3, false},
		{"utf8 rune on chunk boundary", utf8Boundary, 2, false},
		{"beyond rdata limit", strings.Repeat("a", maxTXTRdataLen), 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chunks, err := splitTXTValue(tt.value)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %d chunks", len(chunks))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(chunks) != tt.wantChunks {
				t.Fatalf("expected %d chunks, got %d: %q", tt.wantChunks, len(chunks), chunks)
			}
			for i, chunk := range chunks {
				if len(chunk) > maxTXTChunkLen {
					t.Errorf("chunk %d is %d bytes, limit is %d", i, len(chunk), maxTXTChunkLen)
				}
				if !utf8.ValidString(chunk) {
					t.Errorf("chunk %d is not valid UTF-8: %q", i, chunk)
				}
			}
			if got := strings.Join(chunks, ""); got != tt.value {
				t.Errorf("chunks do not round-trip: got %d bytes, want %d", len(got), len(tt.value))
			}
		})
	}
}

func TestBuildDNSResponseTXTSplitsLongValue(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("dkim.example.com", dns.TypeTXT)
	long := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 400)
	records := []DNSRecord{{Name: "dkim.example.com", Type: "TXT", TTL: 300, Values: []string{long}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", resp.Answer[0])
	}
	if len(txt.Txt) < 2 {
		t.Fatalf("expected the long value to be split, got %d strings", len(txt.Txt))
	}
	if got := strings.Join(txt.Txt, ""); got != long {
		t.Errorf("TXT value does not round-trip: got %d bytes, want %d", len(got), len(long))
	}

	wire, err := resp.Pack()
	if err != nil {
		t.Fatalf("long TXT response must be packable: %v", err)
	}
	unpacked := &dns.Msg{}
	if err := unpacked.Unpack(wire); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if got := strings.Join(unpacked.Answer[0].(*dns.TXT).Txt, ""); got != long {
		t.Errorf("unpacked TXT value does not round-trip: got %d bytes, want %d", len(got), len(long))
	}
}

func TestBuildDNSResponseMX(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeMX)
	records := []DNSRecord{{Name: "example.com", Type: "MX", TTL: 300, Values: []string{"10 mail.example.com"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	mx, ok := resp.Answer[0].(*dns.MX)
	if !ok {
		t.Fatalf("expected MX record, got %T", resp.Answer[0])
	}
	if mx.Preference != 10 {
		t.Errorf("expected preference 10, got %d", mx.Preference)
	}
	if mx.Mx != "mail.example.com." {
		t.Errorf("expected mail.example.com., got %q", mx.Mx)
	}

	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response with MX host %q must be packable: %v", mx.Mx, err)
	}
}

func TestBuildDNSResponseMalformedMXSkipped(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeMX)
	records := []DNSRecord{{Name: "example.com", Type: "MX", TTL: 300, Values: []string{"only-one-field"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 0 {
		t.Fatalf("expected 0 answers, got %d", len(resp.Answer))
	}
}

func TestBuildDNSResponseInvalidMXValuesSkipped(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeMX)
	records := []DNSRecord{{Name: "example.com", Type: "MX", TTL: 300, Values: []string{
		"not-a-number mail.example.com",
		"70000 mail.example.com",
		"10 mail.example.com extra",
		"10 bad..name",
		"10 ",
	}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 0 {
		t.Fatalf("expected invalid MX values to be skipped, got %d answers", len(resp.Answer))
	}
	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response must stay packable: %v", err)
	}
}

func TestBuildDNSResponseNoRecords(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeA)

	resp := dh.BuildDNSResponse(query, nil)
	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("expected NXDOMAIN rcode, got %d", resp.Rcode)
	}
}

func TestBuildDNSResponseUnsupportedType(t *testing.T) {
	dh := newTestHijacker()
	query := makeDNSQuery("example.com", dns.TypeSOA)
	records := []DNSRecord{{Name: "example.com", Type: "SOA", TTL: 300, Values: []string{"ns1.example.com hostmaster.example.com 1 2 3 4 5"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 0 {
		t.Fatalf("expected 0 answers for unsupported type, got %d", len(resp.Answer))
	}
}

func TestBuildDNSResponseNoQuestion(t *testing.T) {
	dh := newTestHijacker()
	query := &dns.Msg{}
	records := []DNSRecord{{Name: "example.com", Type: "A", TTL: 300, Values: []string{"1.2.3.4"}}}

	resp := dh.BuildDNSResponse(query, records)
	if len(resp.Answer) != 0 {
		t.Fatalf("expected 0 answers, got %d", len(resp.Answer))
	}
}

func TestServeHTTPHijackedRecord(t *testing.T) {
	dh := newTestHijacker()
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", TTL: 300, Values: []string{"192.168.1.1"}})

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rr := httptest.NewRecorder()
	dh.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/dns-message" {
		t.Errorf("expected application/dns-message content type, got %q", ct)
	}

	resp := &dns.Msg{}
	if err := resp.Unpack(rr.Body.Bytes()); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A record, got %T", resp.Answer[0])
	}
	if a.A.String() != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1, got %s", a.A.String())
	}
}

// Regression test for the shipped dns_config.json, which stores CNAME and MX
// values without a trailing dot. The handler used to answer 500 because the
// response could not be packed ("dns: domain must be fully qualified").
func TestServeHTTPHijackedCNAMEAndMXValuesWithoutFQDN(t *testing.T) {
	dh := newTestHijacker()
	dh.AddRecord(DNSRecord{Name: "redirect.example.com", Type: "CNAME", TTL: 300, Values: []string{"example.com"}})
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "MX", TTL: 300, Values: []string{"10 mail.example.com"}})

	tests := []struct {
		name  string
		qtype uint16
		want  func(dns.RR) bool
	}{
		{"redirect.example.com", dns.TypeCNAME, func(rr dns.RR) bool {
			cname, ok := rr.(*dns.CNAME)
			return ok && cname.Target == "example.com."
		}},
		{"example.com", dns.TypeMX, func(rr dns.RR) bool {
			mx, ok := rr.(*dns.MX)
			return ok && mx.Preference == 10 && mx.Mx == "mail.example.com."
		}},
	}

	for _, tt := range tests {
		t.Run(dns.TypeToString[tt.qtype], func(t *testing.T) {
			wire, err := makeDNSQuery(tt.name, tt.qtype).Pack()
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
			req.Header.Set("Content-Type", "application/dns-message")
			rr := httptest.NewRecorder()
			dh.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
			}
			resp := &dns.Msg{}
			if err := resp.Unpack(rr.Body.Bytes()); err != nil {
				t.Fatalf("failed to unpack response: %v", err)
			}
			if len(resp.Answer) != 1 {
				t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
			}
			if !tt.want(resp.Answer[0]) {
				t.Errorf("unexpected answer: %s", resp.Answer[0])
			}
		})
	}
}

// Regression test: TXT values longer than 255 bytes used to make the handler
// return 500 ("dns: string exceeded 255 bytes in txt").
func TestServeHTTPHijackedLongTXT(t *testing.T) {
	dh := newTestHijacker()
	long := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 400)
	dh.AddRecord(DNSRecord{Name: "dkim.example.com", Type: "TXT", TTL: 300, Values: []string{long}})

	wire, err := makeDNSQuery("dkim.example.com", dns.TypeTXT).Pack()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rr := httptest.NewRecorder()
	dh.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	resp := &dns.Msg{}
	if err := resp.Unpack(rr.Body.Bytes()); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", resp.Answer[0])
	}
	if got := strings.Join(txt.Txt, ""); got != long {
		t.Errorf("TXT value does not round-trip: got %d bytes, want %d", len(got), len(long))
	}
}

func TestServeHTTPForwardsToUpstream(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query := &dns.Msg{}
		query.Unpack(body)
		reply := new(dns.Msg)
		reply.SetReply(query)
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("93.184.216.34"),
		})
		data, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(data)
	}))
	defer server.Close()

	dh := newTestHijacker()
	dh.dnsApi = server.URL

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rr := httptest.NewRecorder()
	dh.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	resp := &dns.Msg{}
	if err := resp.Unpack(rr.Body.Bytes()); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
}

func TestServeHTTPForwardingError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	dh := newTestHijacker()
	dh.dnsApi = server.URL

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rr := httptest.NewRecorder()
	dh.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", rr.Code)
	}
}

func TestServeHTTPGETQuery(t *testing.T) {
	dh := newTestHijacker()
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", TTL: 300, Values: []string{"192.168.1.1"}})

	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	encoded := base64URLEncode(wire)
	req := httptest.NewRequest("GET", "/dns-query?dns="+encoded, nil)
	rr := httptest.NewRecorder()
	dh.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	resp := &dns.Msg{}
	if err := resp.Unpack(rr.Body.Bytes()); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
}

func base64URLEncode(data []byte) string {
	encoded := base64.URLEncoding.EncodeToString(data)
	return strings.TrimRight(encoded, "=")
}

func TestValidateAPIRequest(t *testing.T) {
	tests := []struct {
		name    string
		req     APIRequest
		wantErr bool
		wantTTL uint32
	}{
		{"valid with ttl", APIRequest{Name: "example.com", Type: "A", TTL: 600, Values: []string{"1.2.3.4"}}, false, 600},
		{"default ttl applied", APIRequest{Name: "example.com", Type: "A", Values: []string{"1.2.3.4"}}, false, 300},
		{"missing name", APIRequest{Type: "A", Values: []string{"1.2.3.4"}}, true, 0},
		{"blank name", APIRequest{Name: "  ", Type: "A", Values: []string{"1.2.3.4"}}, true, 0},
		{"missing type", APIRequest{Name: "example.com", Values: []string{"1.2.3.4"}}, true, 0},
		{"empty values", APIRequest{Name: "example.com", Type: "A"}, true, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req
			err := validateAPIRequest(&req)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if req.TTL != tt.wantTTL {
				t.Errorf("expected TTL %d, got %d", tt.wantTTL, req.TTL)
			}
		})
	}
}

func TestAPIHandler(t *testing.T) {
	dh := newTestHijacker()

	t.Run("POST add record", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/records", strings.NewReader(`{"name":"api.example.com","type":"A","values":["1.2.3.4"]}`))
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d", rr.Code)
		}
		var resp APIResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Success {
			t.Fatal("expected success")
		}
		record, ok := resp.Data.(map[string]interface{})
		if !ok {
			t.Fatalf("expected data to be a record object, got %T", resp.Data)
		}
		if int(record["ttl"].(float64)) != 300 {
			t.Errorf("expected default TTL 300, got %v", record["ttl"])
		}
	})

	t.Run("POST invalid body", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/records", strings.NewReader(`{invalid`))
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("POST validation failure", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/records", strings.NewReader(`{"name":"","type":"A","values":["1.2.3.4"]}`))
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("GET single record", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/records?name=api.example.com&type=A", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rr.Code)
		}
		var resp APIResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Success {
			t.Fatal("expected success")
		}
	})

	t.Run("GET missing params", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/records?name=api.example.com", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("GET not found", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/records?name=nonexistent.com&type=A", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Errorf("expected 404, got %d", rr.Code)
		}
	})

	t.Run("GET list all", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/records", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rr.Code)
		}
		var resp APIResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		records, ok := resp.Data.([]interface{})
		if !ok {
			t.Fatalf("expected data to be an array, got %T", resp.Data)
		}
		if len(records) != 1 {
			t.Errorf("expected 1 record, got %d", len(records))
		}
	})

	t.Run("PUT replace record", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/records", strings.NewReader(`{"name":"api.example.com","type":"A","ttl":600,"values":["5.6.7.8"]}`))
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rr.Code)
		}
	})

	t.Run("GET after PUT returns new value", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/records?name=api.example.com&type=A", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rr.Code)
		}
		var resp APIResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		records := resp.Data.([]interface{})
		record := records[0].(map[string]interface{})
		values := record["values"].([]interface{})
		if values[0].(string) != "5.6.7.8" {
			t.Errorf("expected replaced value 5.6.7.8, got %v", values[0])
		}
		if int(record["ttl"].(float64)) != 600 {
			t.Errorf("expected TTL 600, got %v", record["ttl"])
		}
	})

	t.Run("PUT invalid body", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/records", strings.NewReader(`{invalid`))
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("DELETE record", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/records?name=api.example.com&type=A", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rr.Code)
		}
	})

	t.Run("DELETE not found", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/records?name=api.example.com&type=A", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Errorf("expected 404, got %d", rr.Code)
		}
	})

	t.Run("DELETE missing params", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/records?name=api.example.com", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("unsupported method", func(t *testing.T) {
		req := httptest.NewRequest("PATCH", "/api/records", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected 405, got %d", rr.Code)
		}
	})

	t.Run("OPTIONS preflight", func(t *testing.T) {
		req := httptest.NewRequest("OPTIONS", "/api/records", nil)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200, got %d", rr.Code)
		}
		if origin := rr.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
			t.Errorf("expected CORS header, got %q", origin)
		}
	})
}

func TestAPIListAllMergesDuplicateRecords(t *testing.T) {
	dh := newTestHijacker()
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", TTL: 60, Values: []string{"192.168.1.1"}})
	dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", TTL: 300, Values: []string{"192.168.1.2"}})
	dh.AddRecord(DNSRecord{Name: "www.example.com", Type: "A", TTL: 60, Values: []string{"192.168.1.3"}})

	req := httptest.NewRequest("GET", "/api/records", nil)
	rr := httptest.NewRecorder()
	dh.APIHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var resp APIResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	records, ok := resp.Data.([]interface{})
	if !ok {
		t.Fatalf("expected data to be an array, got %T", resp.Data)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 merged records, got %d: %v", len(records), records)
	}

	// Records are sorted by name.
	first := records[0].(map[string]interface{})
	if first["name"] != "example.com" {
		t.Fatalf("expected example.com first, got %v", first["name"])
	}
	values := first["values"].([]interface{})
	if len(values) != 2 || values[0] != "192.168.1.1" || values[1] != "192.168.1.2" {
		t.Errorf("expected both appended values in insertion order, got %v", values)
	}
	if ttl := int(first["ttl"].(float64)); ttl != 300 {
		t.Errorf("expected merged TTL to be the maximum (300), got %d", ttl)
	}

	second := records[1].(map[string]interface{})
	if second["name"] != "www.example.com" {
		t.Errorf("expected www.example.com second, got %v", second["name"])
	}
}

func TestAPIListAllEmpty(t *testing.T) {
	dh := newTestHijacker()
	req := httptest.NewRequest("GET", "/api/records", nil)
	rr := httptest.NewRecorder()
	dh.APIHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp APIResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	records, ok := resp.Data.([]interface{})
	if !ok {
		t.Fatalf("expected data to be an empty array, got %T (%v)", resp.Data, resp.Data)
	}
	if len(records) != 0 {
		t.Errorf("expected no records, got %d", len(records))
	}
}
