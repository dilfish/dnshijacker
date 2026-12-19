package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestConfigSnapshotDeterministicAndUnmerged(t *testing.T) {
	dh := newTestHijacker()
	dh.dnsApi = "https://resolver.example/dns-query"
	dh.records = map[string][]DNSRecord{
		"z": {{Name: "z.example", Type: "TXT", TTL: 8, Values: []string{"z"}}},
		"a": {
			{Name: "a.example", Type: "A", TTL: 20, Values: []string{"192.0.2.20"}},
			{Name: "a.example", Type: "A", TTL: 10, Values: []string{"192.0.2.10"}},
		},
		"v": {
			{Name: "values.example", Type: "TXT", TTL: 1, Values: []string{"b"}},
			{Name: "values.example", Type: "TXT", TTL: 1, Values: []string{"a"}},
		},
	}

	w := httptest.NewRecorder()
	dh.APIConfigHandler(w, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var got ConfigFile
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := []DNSRecord{
		{Name: "a.example", Type: "A", TTL: 10, Values: []string{"192.0.2.10"}},
		{Name: "a.example", Type: "A", TTL: 20, Values: []string{"192.0.2.20"}},
		{Name: "values.example", Type: "TXT", TTL: 1, Values: []string{"a"}},
		{Name: "values.example", Type: "TXT", TTL: 1, Values: []string{"b"}},
		{Name: "z.example", Type: "TXT", TTL: 8, Values: []string{"z"}},
	}
	if !reflect.DeepEqual(got.Records, want) {
		t.Fatalf("records = %#v, want %#v", got.Records, want)
	}
	if got.DnsApi != dh.dnsApi {
		t.Fatalf("dnsApi = %q", got.DnsApi)
	}

	path := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(path, w.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	loaded := newTestHijacker()
	if err := loaded.LoadConfig(path); err != nil {
		t.Fatalf("export did not load: %v", err)
	}
	if !reflect.DeepEqual(loaded.configSnapshot(), got) {
		t.Fatalf("round trip = %#v, want %#v", loaded.configSnapshot(), got)
	}
}

func TestConfigSnapshotDeepCopyAndConcurrentMutation(t *testing.T) {
	dh := newTestHijacker()
	dh.records["x"] = []DNSRecord{{Name: "x.example", Type: "TXT", TTL: 1, Values: []string{"before"}}}
	snapshot := dh.configSnapshot()
	dh.mu.Lock()
	dh.records["x"][0].Values[0] = "after"
	dh.mu.Unlock()
	if snapshot.Records[0].Values[0] != "before" {
		t.Fatal("snapshot aliases stored Values")
	}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = dh.configSnapshot()
		}()
		go func() {
			defer wg.Done()
			dh.mu.Lock()
			dh.records["x"][0].Values[0] = "mutation"
			dh.mu.Unlock()
		}()
	}
	wg.Wait()
}

func TestAPIConfigHandlerSecurityMethodsAndHeaders(t *testing.T) {
	dh := newTestHijacker()
	dh.apiToken = "secret"
	for _, authorization := range []string{"", "Bearer wrong"} {
		r := httptest.NewRequest(http.MethodGet, "/api/config", nil)
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		dh.APIConfigHandler(w, r)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("authorization %q: status %d", authorization, w.Code)
		}
	}

	preflight := httptest.NewRecorder()
	dh.APIConfigHandler(preflight, httptest.NewRequest(http.MethodOptions, "/api/config", nil))
	if preflight.Code != http.StatusOK {
		t.Fatalf("OPTIONS status = %d", preflight.Code)
	}

	badMethod := httptest.NewRequest(http.MethodPost, "/api/config", nil)
	badMethod.Header.Set("Authorization", "Bearer secret")
	methodResponse := httptest.NewRecorder()
	dh.APIConfigHandler(methodResponse, badMethod)
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "GET, OPTIONS" {
		t.Fatalf("POST status/Allow = %d/%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}

	r := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	dh.APIConfigHandler(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d", w.Code)
	}
	for name, want := range map[string]string{
		"Cache-Control":          "no-store",
		"Content-Type":           "application/json",
		"Content-Disposition":    `attachment; filename="dns_config.json"`,
		"X-Content-Type-Options": "nosniff",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), "GET") || !strings.Contains(strings.ToLower(w.Header().Get("Access-Control-Allow-Headers")), "authorization") {
		t.Error("missing export CORS headers")
	}
	var config ConfigFile
	if err := json.Unmarshal(w.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.DnsApi != defaultDNSAPI || config.Records == nil || len(config.Records) != 0 {
		t.Fatalf("empty config = %#v", config)
	}
}

func TestConfigRouteIsolation(t *testing.T) {
	dh := newTestHijacker()
	if got := serveStatus(dnsMux(dh), "/api/config"); got != http.StatusNotFound {
		t.Fatalf("public status = %d", got)
	}
	if got := serveStatus(adminMux(dh), "/api/config"); got != http.StatusOK {
		t.Fatalf("admin status = %d", got)
	}
}

func serveStatus(handler http.Handler, path string) int {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w.Code
}
