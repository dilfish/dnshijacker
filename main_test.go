package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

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

	rr := httptest.NewRecorder()
	hijacker.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusBadRequest {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusBadRequest)
	}
}

func TestForwardToGoogleDNS(t *testing.T) {
	// Create a mock server to simulate Google DNS API
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify request method and content type
		if r.Method != "POST" {
			t.Errorf("expected POST method, got %v", r.Method)
		}

		contentType := r.Header.Get("Content-Type")
		if contentType != "application/dns-message" {
			t.Errorf("expected Content-Type 'application/dns-message', got %v", contentType)
		}

		// Read the request body
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Errorf("expected non-empty DNS query in request body")
		}

		// Return a mock DNS response
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("mock dns response"))
	}))
	defer server.Close()

	// Note: This test would require modifying forwardToGoogleDNS to accept a custom URL
	// For now, this test is more of a documentation of expected behavior
}
