package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func logEvents(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var result []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var event map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("invalid JSON log: %v", err)
		}
		result = append(result, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestLoggingConfiguration(t *testing.T) {
	for _, level := range []string{"debug", "info", "warn", "error"} {
		for _, format := range []string{"text", "json"} {
			t.Run(level+"/"+format, func(t *testing.T) {
				var out bytes.Buffer
				logger, err := configuredLogger(&out, level, format)
				if err != nil {
					t.Fatal(err)
				}
				logger.Debug("debug event")
				logger.Info("info event")
				logger.Warn("warn event")
				logger.Error("error event")
				want := map[string]int{"debug": 4, "info": 3, "warn": 2, "error": 1}[level]
				if format == "json" {
					events := logEvents(t, out.Bytes())
					if len(events) != want {
						t.Fatalf("got %d events, want %d", len(events), want)
					}
					if events[0]["level"] != strings.ToUpper(level) || events[0]["time"] == nil {
						t.Fatal("missing log metadata")
					}
				} else if strings.Count(out.String(), "\n") != want || !strings.Contains(out.String(), "level=ERROR") {
					t.Fatal("text filtering failed")
				}
			})
		}
	}
	for _, tc := range [][2]string{{"invalid", "text"}, {"info", "invalid"}} {
		if _, err := configuredLogger(io.Discard, tc[0], tc[1]); err == nil {
			t.Fatal("accepted invalid logging configuration")
		}
	}
}

func TestQueryLoggingControls(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enabled, names bool
		every          uint64
		level          string
		want           int
	}{
		{"default off", false, false, 1, "info", 0},
		{"all without names", true, false, 1, "info", 5},
		{"sampled with names", true, true, 2, "info", 3},
		{"filtered", true, true, 1, "warn", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			logger, _ := configuredLogger(&out, tc.level, "json")
			dh := newDNSHijacker(logger)
			dh.queryLog, dh.queryLogEvery, dh.logQueryNames = tc.enabled, tc.every, tc.names
			if err := dh.AddRecord(DNSRecord{Name: "private.example", Type: "A", TTL: 60, Values: []string{"192.0.2.1"}}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 5; i++ {
				queryLocal(t, dh, makeDNSQuery("private.example", dns.TypeA))
			}
			events := logEvents(t, out.Bytes())
			if len(events) != tc.want {
				t.Fatalf("got %d events, want %d", len(events), tc.want)
			}
			for _, event := range events {
				if event["msg"] != "DNS query" || event["qtype"] != "A" || event["source"] != "local" || event["rcode"] != "NOERROR" || event["duration_ms"] == nil {
					t.Fatal("missing query attributes")
				}
				_, hasName := event["qname"]
				if hasName != tc.names {
					t.Fatal("incorrect query name visibility")
				}
			}
			if !tc.names && strings.Contains(out.String(), "private.example") {
				t.Fatal("query name leaked")
			}
		})
	}
}

func TestUpstreamQueryLogs(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if fail {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				wire, _ := io.ReadAll(r.Body)
				query := new(dns.Msg)
				if err := query.Unpack(wire); err != nil {
					t.Error(err)
					return
				}
				reply := new(dns.Msg)
				reply.SetRcode(query, dns.RcodeNameError)
				wire, _ = reply.Pack()
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(wire)
			}))
			defer server.Close()
			var out bytes.Buffer
			logger, _ := configuredLogger(&out, "info", "json")
			dh := newDNSHijacker(logger)
			dh.queryLog, dh.dnsApi = true, server.URL
			wire, _ := makeDNSQuery("private.example", dns.TypeA).Pack()
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
			r.Header.Set("Content-Type", "application/dns-message")
			dh.ServeHTTP(w, r)
			wantCode, wantStatus := "NXDOMAIN", http.StatusOK
			if fail {
				wantCode, wantStatus = "SERVFAIL", http.StatusInternalServerError
			}
			if w.Code != wantStatus {
				t.Fatalf("HTTP %d", w.Code)
			}
			var queries int
			for _, event := range logEvents(t, out.Bytes()) {
				if event["msg"] == "DNS query" {
					queries++
					if event["source"] != "upstream" || event["rcode"] != wantCode {
						t.Fatal("incorrect upstream event")
					}
				}
			}
			if queries != 1 || strings.Contains(out.String(), "private.example") {
				t.Fatal("missing event or domain leaked")
			}
		})
	}
}

func TestConcurrentQuerySampling(t *testing.T) {
	var out bytes.Buffer
	logger, _ := configuredLogger(&out, "info", "json")
	dh := newDNSHijacker(logger)
	dh.queryLog, dh.queryLogEvery = true, 10
	if err := dh.AddRecord(DNSRecord{Name: "private.example", Type: "A", Values: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	wire, _ := makeDNSQuery("private.example", dns.TypeA).Pack()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(wire))
			r.Header.Set("Content-Type", "application/dns-message")
			dh.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("HTTP %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if got := len(logEvents(t, out.Bytes())); got != 10 {
		t.Fatalf("got %d sampled queries, want 10", got)
	}
}

func TestAPIMutationLogPrivacy(t *testing.T) {
	var out bytes.Buffer
	logger, _ := configuredLogger(&out, "info", "json")
	dh := newDNSHijacker(logger)
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		w := httptest.NewRecorder()
		dh.APIHandler(w, httptest.NewRequest(method, "/api/records?name=private.example&type=TXT", strings.NewReader(`{"name":"private.example","type":"TXT","values":["private record content"]}`)))
		if w.Code >= 400 {
			t.Fatalf("HTTP %d", w.Code)
		}
	}
	if strings.Contains(out.String(), "private.example") || strings.Contains(out.String(), "private record content") {
		t.Fatal("record contents leaked")
	}
	events := logEvents(t, out.Bytes())
	if len(events) != 3 {
		t.Fatalf("got %d mutation logs", len(events))
	}
	for i, operation := range []string{"add", "replace", "delete"} {
		if events[i]["operation"] != operation || events[i]["type"] != "TXT" || events[i]["value_count"] == nil {
			t.Fatal("missing API mutation attributes")
		}
	}
}

func TestLoggingStartupValidation(t *testing.T) {
	if raw := os.Getenv("DNSHIJACKER_TEST_LOGGING_ARGS"); raw != "" {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
		os.Args = append([]string{"dnshijacker"}, args...)
		main()
		return
	}
	for _, tc := range []struct {
		name    string
		args    []string
		message string
		json    bool
	}{
		{"invalid level", []string{"-log-level=invalid"}, "Invalid logging configuration", false},
		{"invalid format", []string{"-log-format=invalid"}, "Invalid logging configuration", false},
		{"zero sampling", []string{"-log-format=json", "-query-log-every=0"}, "query-log-every must be positive", true},
		{"initialization failure", []string{"-log-format=json", "-log-level=error", "-config=" + t.TempDir() + "/missing.json"}, "Failed to initialize DNS configuration", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			args, _ := json.Marshal(tc.args)
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLoggingStartupValidation$")
			cmd.Env = append(os.Environ(), "DNSHIJACKER_TEST_LOGGING_ARGS="+string(args))
			output, err := cmd.CombinedOutput()
			if err == nil || ctx.Err() != nil || !strings.Contains(string(output), tc.message) {
				t.Fatalf("unexpected startup result: %v: %s", err, output)
			}
			if tc.json {
				events := logEvents(t, output)
				if len(events) != 1 || events[0]["level"] != "ERROR" {
					t.Fatal("startup error did not use JSON logger")
				}
			}
		})
	}
}
