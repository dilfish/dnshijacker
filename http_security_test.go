package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func securityHijacker() *DNSHijacker {
	return NewDNSHijacker(log.New(io.Discard, "", 0))
}

func securityQuery(t *testing.T) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("security.example.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func securityNoStore(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("response must disable caching")
	}
}

func TestHTTPSecurityDNSRequestLimits(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, size := range []int{maxDNSMessageSize, maxDNSMessageSize + 1, 100001} {
			t.Run(method+"/"+securitySizeName(size), func(t *testing.T) {
				// A zero-question message avoids forwarding; trailing bytes exercise
				// the transport limit independently of DNS parsing.
				body := make([]byte, size)
				target := "/dns-query"
				var reader io.Reader = bytes.NewReader(body)
				if method == http.MethodGet {
					target += "?dns=" + base64.RawURLEncoding.EncodeToString(body)
					reader = nil
				}
				rr := httptest.NewRecorder()
				r := httptest.NewRequest(method, target, reader)
				if method == http.MethodPost {
					r.Header.Set("Content-Type", "application/dns-message")
				}
				securityHijacker().ServeHTTP(rr, r)
				want := http.StatusOK
				if size > maxDNSMessageSize {
					want = http.StatusRequestEntityTooLarge
					securityNoStore(t, rr)
				}
				if rr.Code != want {
					t.Fatalf("status = %d, want %d", rr.Code, want)
				}
			})
		}
	}
}

func securitySizeName(size int) string {
	if size == maxDNSMessageSize {
		return "limit"
	}
	if size == maxDNSMessageSize+1 {
		return "limit-plus-one"
	}
	return "large"
}

const securityRecordJSON = `{"name":"security.example","type":"A","ttl":60,"values":["192.0.2.2"]}`

func TestHTTPSecurityAPIBodyLimitsAndSingleObject(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		for _, tc := range []struct {
			name, body string
			status     int
		}{
			{"whitespace at limit", securityRecordJSON + strings.Repeat(" ", maxAPIRequestSize-len(securityRecordJSON)), http.StatusOK},
			{"oversized whitespace tail", securityRecordJSON + strings.Repeat(" ", maxAPIRequestSize+1-len(securityRecordJSON)), http.StatusRequestEntityTooLarge},
			{"oversized garbage tail", securityRecordJSON + strings.Repeat("x", maxAPIRequestSize), http.StatusRequestEntityTooLarge},
			{"oversized object", `{"extra":"` + strings.Repeat("x", maxAPIRequestSize) + `"}`, http.StatusRequestEntityTooLarge},
			{"second object", securityRecordJSON + `{}`, http.StatusBadRequest},
			{"second null", securityRecordJSON + ` null`, http.StatusBadRequest},
			{"garbage tail", securityRecordJSON + `!`, http.StatusBadRequest},
			{"array", `[]`, http.StatusBadRequest},
			{"null", `null`, http.StatusBadRequest},
			{"empty", ``, http.StatusBadRequest},
			{"malformed", `{"name":`, http.StatusBadRequest},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				dh := securityHijacker()
				if err := dh.AddRecord(DNSRecord{Name: "security.example", Type: "A", TTL: 30, Values: []string{"192.0.2.1"}}); err != nil {
					t.Fatal(err)
				}
				before := dh.GetRecords("security.example", "A")
				rr := httptest.NewRecorder()
				dh.APIHandler(rr, httptest.NewRequest(method, "/api/records", strings.NewReader(tc.body)))
				want := tc.status
				if want == http.StatusOK && method == http.MethodPost {
					want = http.StatusCreated
				}
				if rr.Code != want {
					t.Fatalf("status = %d, want %d", rr.Code, want)
				}
				securityNoStore(t, rr)
				after := dh.GetRecords("security.example", "A")
				if want >= 400 && !reflect.DeepEqual(before, after) {
					t.Fatal("rejected request changed records")
				}
				if want < 400 && reflect.DeepEqual(before, after) {
					t.Fatal("valid request did not change records")
				}
			})
		}
	}
}

type securityFailingReader struct{ io.Reader }

func (r securityFailingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		return n, errors.New("body read failed")
	}
	return n, err
}

func TestHTTPSecurityAPIRequiresEOF(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		dh := securityHijacker()
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/api/records", securityFailingReader{strings.NewReader(securityRecordJSON)})
		dh.APIHandler(rr, r)
		if rr.Code != http.StatusBadRequest || len(dh.records) != 0 {
			t.Fatal("body read failure must reject the request without mutation")
		}
		securityNoStore(t, rr)
	}
}

func TestHTTPSecurityUpstreamOversizedValidPrefix(t *testing.T) {
	wire := securityQuery(t)
	reply := new(dns.Msg)
	if err := reply.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	reply.Response = true
	prefix, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	body := append(prefix, make([]byte, maxUpstreamResponseSize+1-len(prefix))...)
	if err := new(dns.Msg).Unpack(body[:maxUpstreamResponseSize]); err != nil {
		t.Fatalf("test requires a valid DNS prefix: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(body)
	}))
	defer server.Close()
	dh := securityHijacker()
	dh.dnsApi = server.URL
	if _, err := dh.forwardToGoogleDNS(wire); err == nil {
		t.Fatal("oversized response with valid DNS prefix accepted")
	}
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	dh.ServeHTTP(rr, r)
	if rr.Code != http.StatusInternalServerError || rr.Body.String() != "Failed to query DNS\n" {
		t.Fatal("upstream failure must return the generic error")
	}
	securityNoStore(t, rr)
}

func TestHTTPSecurityUpstreamErrorDoesNotLeak(t *testing.T) {
	const privateBody = "private upstream diagnostic"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, privateBody)
	}))
	defer server.Close()
	dh := securityHijacker()
	dh.dnsApi = server.URL
	var logs bytes.Buffer
	dh.logger = slog.New(slog.NewTextHandler(&logs, nil))
	wire := securityQuery(t)
	_, err := dh.forwardToGoogleDNS(wire)
	if err == nil || strings.Contains(err.Error(), privateBody) || !strings.Contains(err.Error(), "502") {
		t.Fatal("upstream error must contain status only")
	}
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	dh.ServeHTTP(rr, r)
	if rr.Code != http.StatusInternalServerError || rr.Body.String() != "Failed to query DNS\n" {
		t.Fatal("upstream failure must return the generic error")
	}
	if !strings.Contains(logs.String(), "502") || strings.Contains(logs.String(), privateBody) {
		t.Fatal("upstream status must be logged without its body")
	}
	securityNoStore(t, rr)
}

func TestHTTPSecurityUpstreamAge(t *testing.T) {
	for _, tc := range []struct {
		name, age string
		want      uint32
	}{
		{"absent", "", 60},
		{"younger", "20", 40},
		{"equal", "60", 0},
		{"older", "90", 0},
		{"negative", "-1", 0},
		{"invalid", "invalid", 0},
		{"overflow", "18446744073709551616", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queryWire := securityQuery(t)
			query := new(dns.Msg)
			if err := query.Unpack(queryWire); err != nil {
				t.Fatal(err)
			}
			reply := new(dns.Msg)
			reply.SetReply(query)
			for _, section := range []*[]dns.RR{&reply.Answer, &reply.Ns, &reply.Extra} {
				*section = append(*section, &dns.TXT{
					Hdr: dns.RR_Header{Name: "security.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{"age"},
				})
			}
			reply.SetEdns0(1232, true)
			optTTL := reply.IsEdns0().Hdr.Ttl
			wire, err := reply.Pack()
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/dns-message")
				if tc.age != "" {
					w.Header().Set("Age", tc.age)
				}
				w.Write(wire)
			}))
			defer server.Close()
			dh := securityHijacker()
			dh.dnsApi = server.URL
			response, err := dh.forwardToGoogleDNS(queryWire)
			if err != nil {
				t.Fatal(err)
			}
			for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
				for _, rr := range section {
					if rr.Header().Rrtype != dns.TypeOPT && rr.Header().Ttl != tc.want {
						t.Fatalf("remaining TTL = %d, want %d", rr.Header().Ttl, tc.want)
					}
				}
			}
			if response.IsEdns0() == nil || response.IsEdns0().Hdr.Ttl != optTTL {
				t.Fatal("Age modified OPT flags")
			}
		})
	}
}

func TestHTTPSecurityUpstreamTimeoutAndCancellation(t *testing.T) {
	for _, mode := range []string{"timeout", "inbound cancellation"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			canceled := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				close(started)
				<-r.Context().Done()
				close(canceled)
			}))
			defer server.Close()
			dh := securityHijacker()
			dh.dnsApi = server.URL
			dh.httpClient = &http.Client{Timeout: 2 * time.Second}
			if mode == "timeout" {
				dh.httpClient.Timeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(securityQuery(t))).WithContext(ctx)
			r.Header.Set("Content-Type", "application/dns-message")
			rr := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				dh.ServeHTTP(rr, r)
				close(done)
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("upstream request did not start")
			}
			if mode == "inbound cancellation" {
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("upstream request did not stop promptly")
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("upstream context was not canceled")
			}
			if rr.Code != http.StatusInternalServerError || rr.Body.String() != "Failed to query DNS\n" {
				t.Fatal("timeout/cancellation must return the generic error")
			}
			securityNoStore(t, rr)
		})
	}
}

func TestHTTPSecurityAPIAuthenticationAndPreflight(t *testing.T) {
	dh := securityHijacker()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal("cannot initialize authentication test")
	}
	dh.apiToken = base64.RawURLEncoding.EncodeToString(secret)
	wrongSecret := append([]byte(nil), secret...)
	wrongSecret[0] ^= 1
	wrongAuthorization := "Bearer " + base64.RawURLEncoding.EncodeToString(wrongSecret)
	if err := dh.AddRecord(DNSRecord{Name: "security.example", Type: "A", TTL: 30, Values: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		for _, authorization := range []string{"", "Bearer " + base64.RawURLEncoding.EncodeToString(secret[:16]), wrongAuthorization} {
			before := dh.GetRecords("security.example", "A")
			r := httptest.NewRequest(method, "/api/records?name=security.example&type=A", strings.NewReader(securityRecordJSON))
			if authorization != "" {
				r.Header.Set("Authorization", authorization)
			}
			rr := httptest.NewRecorder()
			dh.APIHandler(rr, r)
			if rr.Code != http.StatusUnauthorized || rr.Header().Get("WWW-Authenticate") == "" {
				t.Fatalf("%s must require authentication", method)
			}
			securityNoStore(t, rr)
			if !reflect.DeepEqual(before, dh.GetRecords("security.example", "A")) || len(dh.records) != 1 {
				t.Fatal("unauthorized request changed state")
			}
		}
	}
	preflight := httptest.NewRequest(http.MethodOptions, "/api/records", nil)
	preflight.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	rr := httptest.NewRecorder()
	dh.APIHandler(rr, preflight)
	if rr.Code != http.StatusOK || !strings.Contains(strings.ToLower(rr.Header().Get("Access-Control-Allow-Headers")), "authorization") {
		t.Fatal("preflight must allow Authorization without authentication")
	}
	securityNoStore(t, rr)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		r := httptest.NewRequest(method, "/api/records?name=security.example&type=A", strings.NewReader(securityRecordJSON))
		r.Header.Set("Authorization", "Bearer "+dh.apiToken)
		rr := httptest.NewRecorder()
		dh.APIHandler(rr, r)
		want := http.StatusOK
		if method == http.MethodPost {
			want = http.StatusCreated
		}
		if rr.Code != want {
			t.Fatalf("authenticated %s status = %d, want %d", method, rr.Code, want)
		}
		securityNoStore(t, rr)
		records := dh.GetRecords("security.example", "A")
		if method == http.MethodPost && len(records) != 2 {
			t.Fatal("authenticated create did not append")
		}
		if method == http.MethodPut && (len(records) != 1 || records[0].Values[0] != "192.0.2.2") {
			t.Fatal("authenticated update did not replace")
		}
		if method == http.MethodDelete && len(records) != 0 {
			t.Fatal("authenticated delete did not remove records")
		}
	}
}

func FuzzHTTPSecurityDNSUnpack(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > maxDNSMessageSize {
			return
		}
		msg, err := securityHijacker().ParseDNSQuery(wire)
		if err == nil && msg == nil {
			t.Fatal("successful unpack returned nil")
		}
	})
}

func FuzzHTTPSecurityGETDecode(f *testing.F) {
	f.Add("AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE")
	f.Add("!")
	f.Add("")
	f.Add(base64.RawURLEncoding.EncodeToString(make([]byte, maxDNSMessageSize+1)))
	f.Fuzz(func(t *testing.T, encoded string) {
		r := &http.Request{URL: &url.URL{RawQuery: "dns=" + url.QueryEscape(encoded)}}
		wire, err := extractDNSQueryFromGET(r)
		if err != nil {
			return
		}
		if len(wire) > maxDNSMessageSize {
			t.Fatal("decoded query exceeds limit")
		}
		securityHijacker().ParseDNSQuery(wire)
	})
}
