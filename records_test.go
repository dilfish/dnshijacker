package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func queryLocal(t *testing.T, dh *DNSHijacker, query *dns.Msg) *dns.Msg {
	t.Helper()
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	dh.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
	reply := new(dns.Msg)
	if err := reply.Unpack(w.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if reply.Id != query.Id || !reply.Response {
		t.Fatal("invalid reply header")
	}
	return reply
}

func TestRejectQuestionCounts(t *testing.T) {
	for _, count := range []int{0, 2} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			query := makeDNSQuery("example.com", dns.TypeA)
			if count == 0 {
				query.Question = nil
			} else {
				query.Question = append(query.Question, query.Question[0])
			}
			dh := newTestHijacker()
			if reply := queryLocal(t, dh, query); reply.Rcode != dns.RcodeFormatError {
				t.Fatalf("rcode = %d", reply.Rcode)
			}
		})
	}
}

func TestLocalCNAMEChains(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			dh := newTestHijacker()
			for _, record := range []DNSRecord{
				{Name: "alias.example", Type: "CNAME", Values: []string{"next.example"}},
				{Name: "next.example", Type: "CNAME", Values: []string{"target.example"}},
				{Name: "target.example", Type: "A", Values: []string{"192.0.2.1"}},
				{Name: "target.example", Type: "AAAA", Values: []string{"2001:db8::1"}},
			} {
				if err := dh.AddRecord(record); err != nil {
					t.Fatal(err)
				}
			}
			reply := queryLocal(t, dh, makeDNSQuery("ALIAS.example", qtype))
			if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 3 {
				t.Fatalf("unexpected reply: %s", reply)
			}
			if reply.Answer[2].Header().Rrtype != qtype || reply.Answer[2].Header().Name != "target.example." {
				t.Fatal(reply)
			}
			if reply.Question[0].Name != "ALIAS.example." {
				t.Fatal("original question changed")
			}
			cname := queryLocal(t, dh, makeDNSQuery("alias.example", dns.TypeCNAME))
			if len(cname.Answer) != 1 {
				t.Fatal(cname)
			}
		})
	}
	t.Run("external target", func(t *testing.T) {
		dh := newTestHijacker()
		if err := dh.AddRecord(DNSRecord{Name: "alias.example", Type: "CNAME", Values: []string{"external.example"}}); err != nil {
			t.Fatal(err)
		}
		reply := queryLocal(t, dh, makeDNSQuery("alias.example", dns.TypeA))
		if len(reply.Answer) != 1 || reply.Rcode != dns.RcodeSuccess {
			t.Fatal(reply)
		}
	})
	for _, count := range []int{2, 17} {
		t.Run(fmt.Sprintf("loop-or-limit-%d", count), func(t *testing.T) {
			dh := newTestHijacker()
			for i := 0; i < count; i++ {
				target := i + 1
				if count == 2 {
					target %= count
				}
				if err := dh.AddRecord(DNSRecord{Name: fmt.Sprintf("n%d.example", i), Type: "CNAME", Values: []string{fmt.Sprintf("n%d.example", target)}}); err != nil {
					t.Fatal(err)
				}
			}
			reply := queryLocal(t, dh, makeDNSQuery("n0.example", dns.TypeA))
			if reply.Rcode != dns.RcodeServerFailure || len(reply.Answer) != 0 {
				t.Fatal(reply)
			}
		})
	}
}

func TestInvalidWritesPreserveState(t *testing.T) {
	dh := newTestHijacker()
	if err := dh.AddRecord(DNSRecord{Name: "example.com", Type: "A", Values: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"name":"example.com","type":"A","values":["invalid"]}`,
		`{"name":"example.com","type":"CNAME","values":["other.example"]}`,
		`{"name":"example.com","type":"NS","values":["ns.example"]}`,
	} {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			w := httptest.NewRecorder()
			dh.APIHandler(w, httptest.NewRequest(method, "/api/records", strings.NewReader(body)))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s: HTTP %d", method, w.Code)
			}
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	for _, config := range []string{
		`{"records":[{"name":"example.com","type":"A","values":["bad"]}]}`,
		`{"dnsApi":"ftp://example.com","records":[]}`,
		`{"records":[{"name":"x.example","type":"A","values":["192.0.2.1"]},{"name":"x.example","type":"CNAME","values":["y.example"]}]}`,
	} {
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		if err := dh.LoadConfig(path); err == nil {
			t.Fatal("accepted invalid config")
		}
		if got := dh.GetRecords("example.com", "A"); len(got) != 1 || got[0].Values[0] != "192.0.2.1" {
			t.Fatal("state changed")
		}
	}
}

func TestInitializationAndReadiness(t *testing.T) {
	dh := newTestHijacker()
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		dh.readinessHandler(w, httptest.NewRequest("GET", "/readyz", nil))
		if w.Code != want {
			t.Fatalf("ready status %d, want %d", w.Code, want)
		}
	}
	check(http.StatusServiceUnavailable)
	missing := filepath.Join(t.TempDir(), "missing.json")
	if err := dh.initialize(missing, true); err == nil {
		t.Fatal("accepted missing config")
	}
	check(http.StatusServiceUnavailable)
	if err := dh.initialize("dns_config.json", true); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK)
	if err := dh.initialize(missing, false); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK)
	if dh.localResponse(makeDNSQuery("example.com", dns.TypeA)) != nil {
		t.Fatal("pure proxy still hijacks queries")
	}
}

// Exercise the actual startup path: an invalid configuration must exit before
// opening any listener, rather than silently starting an upstream-only proxy.
func TestStartupRejectsInvalidConfig(t *testing.T) {
	if os.Getenv("DNSHIJACKER_TEST_STARTUP") == "1" {
		os.Args = []string{"dnshijacker", "-config", os.Getenv("DNSHIJACKER_TEST_CONFIG"), "-port", "127.0.0.1:0"}
		main()
		return
	}
	path := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(path, []byte(`{"records":[{"name":"x.example","type":"A","values":["invalid"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupRejectsInvalidConfig$")
	cmd.Env = append(os.Environ(), "DNSHIJACKER_TEST_STARTUP=1", "DNSHIJACKER_TEST_CONFIG="+path)
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err == nil || !strings.Contains(string(output), "Failed to initialize DNS configuration") {
		t.Fatalf("startup did not reject configuration: %v: %s", err, output)
	}
}

func TestRecordCopiesAndConcurrentReplace(t *testing.T) {
	dh := newTestHijacker()
	record := DNSRecord{Name: "example.com", Type: "A", Values: []string{"192.0.2.1"}}
	if err := dh.AddRecord(record); err != nil {
		t.Fatal(err)
	}
	record.Values[0] = "invalid"
	got := dh.GetRecords("example.com", "A")
	got[0].Values[0] = "invalid"
	if dh.GetRecords("example.com", "A")[0].Values[0] != "192.0.2.1" {
		t.Fatal("internal values escaped")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := dh.ReplaceRecord(DNSRecord{Name: "example.com", Type: "A", Values: []string{"192.0.2.2"}}); err != nil {
					t.Error(err)
					return
				}
				if len(dh.GetRecords("example.com", "A")) != 1 {
					t.Error("non-atomic replacement")
				}
			}
		}()
	}
	wg.Wait()
}
