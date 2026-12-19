package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func dohRequest(method string, wire []byte) *http.Request {
	r := httptest.NewRequest(method, "/dns-query", bytes.NewReader(wire))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/dns-message")
	}
	return r
}

func TestRFC8484RequestValidation(t *testing.T) {
	dh := newTestHijacker()
	if err := dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", Values: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	for _, tc := range []struct {
		name, method, target, contentType string
		want                              int
	}{
		{"post valid", "POST", "/dns-query", "application/dns-message", 200},
		{"post parameter", "POST", "/dns-query", "application/dns-message; charset=binary", 200},
		{"post malformed parameter", "POST", "/dns-query", "application/dns-message; invalid", 415},
		{"post missing type", "POST", "/dns-query", "", 415},
		{"post wrong type", "POST", "/dns-query", "application/octet-stream", 415},
		{"get valid", "GET", "/dns-query?dns=" + base64URLEncode(wire), "", 200},
		{"get padded", "GET", "/dns-query?dns=" + base64URLEncode(wire) + "=", "", 400},
		{"get duplicate", "GET", "/dns-query?dns=" + base64URLEncode(wire) + "&dns=" + base64URLEncode(wire), "", 400},
		{"head unsupported", "HEAD", "/dns-query", "", 405},
		{"delete unsupported", "DELETE", "/dns-query", "", 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, bytes.NewReader(wire))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			w := httptest.NewRecorder()
			dh.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("HTTP %d, want %d", w.Code, tc.want)
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("missing nosniff")
			}
			if tc.want == 405 && w.Header().Get("Allow") != "GET, OPTIONS, POST" {
				t.Fatal("missing Allow")
			}
		})
	}
}

func TestUpstreamResponseValidation(t *testing.T) {
	query := makeDNSQuery("example.com", dns.TypeA)
	wire, _ := query.Pack()
	for _, tc := range []struct {
		name, contentType string
		mutate            func(*dns.Msg)
	}{
		{"missing content type", "", func(*dns.Msg) {}},
		{"wrong content type", "application/octet-stream", func(*dns.Msg) {}},
		{"not response", "application/dns-message", func(m *dns.Msg) { m.Response = false }},
		{"wrong id", "application/dns-message", func(m *dns.Msg) { m.Id++ }},
		{"no question", "application/dns-message", func(m *dns.Msg) { m.Question = nil }},
		{"wrong name", "application/dns-message", func(m *dns.Msg) { m.Question[0].Name = "other.example." }},
		{"wrong type", "application/dns-message", func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }},
		{"wrong class", "application/dns-message", func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				response := new(dns.Msg)
				response.SetReply(query)
				tc.mutate(response)
				body, _ := response.Pack()
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.Write(body)
			}))
			defer server.Close()
			dh := newTestHijacker()
			dh.dnsApi = server.URL
			if _, err := dh.forwardToGoogleDNS(wire); err == nil {
				t.Fatal("accepted invalid upstream response")
			}
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		q.Unpack(body)
		response := new(dns.Msg)
		response.SetReply(q)
		wire, _ := response.Pack()
		w.Header().Set("Content-Type", "Application/DNS-Message")
		w.Write(wire)
	}))
	defer server.Close()
	dh := newTestHijacker()
	dh.dnsApi = server.URL
	if _, err := dh.forwardToGoogleDNS(wire); err != nil {
		t.Fatal(err)
	}
}

func TestDNSConcurrencyLimit(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		started <- struct{}{}
		<-release
		q := new(dns.Msg)
		q.Unpack(body)
		response := new(dns.Msg)
		response.SetReply(q)
		wire, _ := response.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer server.Close()
	dh := newTestHijacker()
	dh.dnsApi = server.URL
	dh.requestSlots = make(chan struct{}, 1)
	wire, _ := makeDNSQuery("missing.example", dns.TypeA).Pack()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); dh.ServeHTTP(w, dohRequest("POST", wire)); done <- w }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first request did not start")
	}
	w := httptest.NewRecorder()
	dh.ServeHTTP(w, dohRequest("POST", wire))
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("HTTP %d", w.Code)
	}
	close(release)
	select {
	case w := <-done:
		if w.Code != 200 {
			t.Fatalf("HTTP %d", w.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("first request did not finish")
	}
}

func TestPerClientRateLimit(t *testing.T) {
	dh := newTestHijacker()
	dh.requestLimiter = newRequestLimiter(0.01, 2)
	if err := dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", Values: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	wire, _ := makeDNSQuery("example.com", dns.TypeA).Pack()
	for i, want := range []int{200, 200, 429} {
		r := dohRequest("POST", wire)
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		dh.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("request %d: HTTP %d", i, w.Code)
		}
	}
	r := dohRequest("POST", wire)
	r.RemoteAddr = "192.0.2.11:1234"
	w := httptest.NewRecorder()
	dh.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("rate limits were not per-client")
	}
}

func TestLimitValidationAndClientAddress(t *testing.T) {
	for _, tc := range []struct {
		concurrent int
		rate       float64
		burst      int
		valid      bool
	}{{0, 0, 0, true}, {1, 1, 1, true}, {-1, 1, 1, false}, {1, -1, 1, false}, {1, 1, -1, false}, {1, 0, 1, false}, {1, 1, 0, false}} {
		if (validateLimits(tc.concurrent, tc.rate, tc.burst) == nil) != tc.valid {
			t.Fatal(tc)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:1234"
	if got := requestClientIP(r); got != "2001:db8::1" {
		t.Fatal(got)
	}
}

func TestConcurrencyCancellationReleasesSlot(t *testing.T) {
	dh := newTestHijacker()
	dh.requestSlots = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wire, _ := makeDNSQuery("missing.example", dns.TypeA).Pack()
	r := dohRequest("POST", wire).WithContext(ctx)
	w := httptest.NewRecorder()
	dh.ServeHTTP(w, r)
	if len(dh.requestSlots) != 0 {
		t.Fatal("slot leaked")
	}
}

func TestLimiterConcurrentSafety(t *testing.T) {
	l := newRequestLimiter(1, 1000)
	var allowed atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if l.allow("same", time.Now()) {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if allowed.Load() != 100 {
		t.Fatalf("allowed %d", allowed.Load())
	}
}

func TestNoForwardedClientIPTrust(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("X-Forwarded-For", strings.Repeat("198.51.100.1", 1))
	if requestClientIP(r) != "192.0.2.1" {
		t.Fatal("trusted spoofable forwarded address")
	}
}
