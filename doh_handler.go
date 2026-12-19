package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ServeHTTP implements the http.Handler interface
func (dh *DNSHijacker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var dnsQuery []byte
	var err error

	// Set CORS headers
	origin := dh.allowedOrigin
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS, POST")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	// Handle OPTIONS request for CORS preflight
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, OPTIONS, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	release, allowed := dh.acquireRequest(w, r)
	if !allowed {
		return
	}
	defer release()

	// Extract DNS query based on method
	if r.Method == http.MethodGet {
		dnsQuery, err = extractDNSQueryFromGET(r)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid query: %v", err), requestBodyErrorStatus(err))
			return
		}
	} else if r.Method == http.MethodPost {
		if normalizeMediaType(r.Header.Get("Content-Type")) != "application/dns-message" {
			http.Error(w, "Content-Type must be application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxDNSMessageSize)
		defer r.Body.Close()
		dnsQuery, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to read body: %v", err), requestBodyErrorStatus(err))
			return
		}
	}

	if len(dnsQuery) == 0 {
		http.Error(w, "DNS query is empty", http.StatusBadRequest)
		return
	}

	// Parse DNS query
	query, err := dh.ParseDNSQuery(dnsQuery)
	if err != nil {
		dh.logger.Warn("Failed to parse DNS query", "error", err)
		http.Error(w, fmt.Sprintf("Failed to parse query: %v", err), http.StatusBadRequest)
		return
	}

	// Get the question
	var response *dns.Msg
	if len(query.Question) != 1 {
		response = &dns.Msg{}
		response.SetRcode(query, dns.RcodeFormatError)
	} else {
		question := query.Question[0]
		started := time.Now()
		sampled := dh.shouldLogQuery()
		source := "local"

		// Check if we have hijacked records for this query
		response = dh.localResponse(query)
		if response == nil {
			source = "upstream"
			response, err = dh.forwardToGoogleDNS(dnsQuery, r.Context())
			if err != nil {
				dh.logger.Error("Upstream DNS query failed", "error", err)
				if sampled {
					dh.logQuery(question, source, dns.RcodeServerFailure, started)
				}
				http.Error(w, "Failed to query DNS", http.StatusInternalServerError)
				return
			}
		}
		if sampled {
			dh.logQuery(question, source, response.Rcode, started)
		}
	}

	// Serialize response
	responseData, err := response.Pack()
	if err != nil {
		dh.logger.Error("Failed to pack DNS response", "error", err)
		http.Error(w, fmt.Sprintf("Failed to pack response: %v", err), http.StatusInternalServerError)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", dnsCacheControl(response))
	w.WriteHeader(http.StatusOK)

	// Write response
	_, err = w.Write(responseData)
	if err != nil {
		dh.logger.Error("Error writing DNS response", "error", err)
	}
}

// forwardToGoogleDNS forwards DNS query to configured DNS API endpoint
func (dh *DNSHijacker) forwardToGoogleDNS(dnsQuery []byte, contexts ...context.Context) (*dns.Msg, error) {
	// Use configured DNS API endpoint
	dh.mu.RLock()
	dnsApiURL := dh.dnsApi
	dh.mu.RUnlock()
	if dnsApiURL == "" {
		dnsApiURL = "https://dns.google/dns-query" // Fallback to default
	}

	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dnsApiURL, bytes.NewReader(dnsQuery))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "DNSHijacker/1.0")

	client := dh.httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to query DNS API: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS API returned status %d", resp.StatusCode)
	}
	if normalizeMediaType(resp.Header.Get("Content-Type")) != "application/dns-message" {
		return nil, fmt.Errorf("DNS API returned invalid Content-Type")
	}

	responseData, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}
	if len(responseData) > maxUpstreamResponseSize {
		return nil, fmt.Errorf("DNS API response exceeds %d bytes", maxUpstreamResponseSize)
	}

	// Parse response
	response := &dns.Msg{}
	err = response.Unpack(responseData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DNS response: %v", err)
	}
	query := new(dns.Msg)
	if err := query.Unpack(dnsQuery); err != nil {
		return nil, fmt.Errorf("failed to validate original DNS query: %v", err)
	}
	if err := validateUpstreamResponse(query, response); err != nil {
		return nil, err
	}
	if ageHeader := resp.Header.Get("Age"); ageHeader != "" {
		age, ageErr := strconv.ParseUint(strings.TrimSpace(ageHeader), 10, 64)
		for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
			for _, rr := range section {
				header := rr.Header()
				if header.Rrtype == dns.TypeOPT {
					continue
				}
				if ageErr != nil || age >= uint64(header.Ttl) {
					header.Ttl = 0
				} else {
					header.Ttl -= uint32(age)
				}
			}
		}
	}

	return response, nil
}

// extractDNSQueryFromGET extracts DNS query from GET request
// According to RFC 8484, the query can be in base64url format in the "dns" parameter
func extractDNSQueryFromGET(r *http.Request) ([]byte, error) {
	queryParams, exists := r.URL.Query()["dns"]
	if !exists || len(queryParams) != 1 || queryParams[0] == "" {
		return nil, fmt.Errorf("missing 'dns' query parameter")
	}
	queryParam := queryParams[0]
	if strings.Contains(queryParam, "=") {
		return nil, fmt.Errorf("'dns' must use unpadded base64url encoding")
	}
	if len(queryParam) > base64.URLEncoding.EncodedLen(maxDNSMessageSize) {
		return nil, &http.MaxBytesError{Limit: maxDNSMessageSize}
	}

	dnsQuery, err := base64.RawURLEncoding.DecodeString(queryParam)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %v", err)
	}
	if len(dnsQuery) > maxDNSMessageSize {
		return nil, &http.MaxBytesError{Limit: maxDNSMessageSize}
	}

	return dnsQuery, nil
}

func validateUpstreamResponse(query, response *dns.Msg) error {
	if !response.Response {
		return fmt.Errorf("DNS API returned a query instead of a response")
	}
	if response.Id != query.Id {
		return fmt.Errorf("DNS API response ID does not match query")
	}
	if len(response.Question) != len(query.Question) {
		return fmt.Errorf("DNS API response question count does not match query")
	}
	for i := range query.Question {
		got, want := response.Question[i], query.Question[i]
		if !strings.EqualFold(got.Name, want.Name) || got.Qtype != want.Qtype || got.Qclass != want.Qclass {
			return fmt.Errorf("DNS API response question does not match query")
		}
	}
	return nil
}
