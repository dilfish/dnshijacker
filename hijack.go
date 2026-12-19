package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// DNSRecord represents a hijacked DNS record
type DNSRecord struct {
	Name   string   `json:"name"`   // Domain name (e.g., "example.com")
	Type   string   `json:"type"`   // Record type (A, AAAA, CNAME, etc.)
	TTL    uint32   `json:"ttl"`    // Time to live
	Values []string `json:"values"` // Record values (IPs, hostnames, etc.)
}

// ConfigFile represents the structure of the configuration file
type ConfigFile struct {
	DnsApi  string      `json:"dnsApi"`  // DNS API endpoint URL
	Records []DNSRecord `json:"records"` // List of DNS records to hijack
}

// DNSHijacker is an HTTP handler that hijacks DNS requests
type DNSHijacker struct {
	records        map[string][]DNSRecord
	dnsApi         string
	apiToken       string
	allowedOrigin  string
	httpClient     *http.Client
	ready          bool
	hijackDisabled bool
	mu             sync.RWMutex
	logger         *slog.Logger
	queryLog       bool
	queryLogEvery  uint64
	logQueryNames  bool
	queryCounter   atomic.Uint64
	requestSlots   chan struct{}
	requestLimiter *requestLimiter
}

// NewDNSHijacker creates a new DNS hijacker instance
func NewDNSHijacker(logger *log.Logger) *DNSHijacker {
	out := io.Discard
	if logger != nil {
		out = logger.Writer()
	}
	structured, _ := configuredLogger(out, "info", "text")
	return newDNSHijacker(structured)
}

func newDNSHijacker(logger *slog.Logger) *DNSHijacker {
	return &DNSHijacker{
		records:       make(map[string][]DNSRecord),
		logger:        logger,
		allowedOrigin: "*",
		httpClient:    &http.Client{Timeout: 5 * time.Second},
		queryLogEvery: 1,
	}
}

const (
	maxDNSMessageSize       = 65535
	maxAPIRequestSize       = 1 << 20
	maxUpstreamResponseSize = 65535
)

// LoadConfig loads DNS records from a JSON configuration file
func (dh *DNSHijacker) LoadConfig(configPath string) error {
	// Read config file
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %v", err)
	}

	// Parse JSON
	var config ConfigFile
	err = json.Unmarshal(data, &config)
	if err != nil {
		return fmt.Errorf("failed to parse config file: %v", err)
	}

	if config.DnsApi == "" {
		config.DnsApi = defaultDNSAPI
	}
	endpoint, err := url.Parse(config.DnsApi)
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "https" && endpoint.Scheme != "http") || endpoint.User != nil || endpoint.Fragment != "" {
		return fmt.Errorf("dnsApi must be an HTTP(S) URL without credentials or fragment")
	}
	records := make(map[string][]DNSRecord)
	for i, record := range config.Records {
		if err := validateDNSRecord(&record); err != nil {
			return fmt.Errorf("record %d: %w", i+1, err)
		}
		key := recordKey(record.Name, record.Type)
		records[key] = append(records[key], record)
	}
	if err := validateRecordSet(records); err != nil {
		return err
	}
	dh.mu.Lock()
	dh.records = records
	dh.dnsApi = config.DnsApi
	dh.ready = true
	dh.mu.Unlock()
	dh.logger.Info("DNS configuration loaded", "record_count", len(config.Records))
	return nil
}

// AddRecord adds a DNS record to the hijacker
func (dh *DNSHijacker) AddRecord(record DNSRecord) error {
	return dh.storeRecord(record, false)
}

// GetRecords retrieves DNS records for a given domain and type
func (dh *DNSHijacker) GetRecords(domain string, recordType string) []DNSRecord {
	dh.mu.RLock()
	defer dh.mu.RUnlock()

	// Normalize domain name
	domain = strings.ToLower(domain)
	if !strings.HasSuffix(domain, ".") {
		domain += "."
	}

	// Normalize record type
	recordType = strings.ToUpper(recordType)

	// Create lookup key
	key := fmt.Sprintf("%s:%s", domain, recordType)

	return cloneRecords(dh.records[key])
}

// ParseDNSQuery parses a DNS wire format query
func (dh *DNSHijacker) ParseDNSQuery(queryData []byte) (*dns.Msg, error) {
	msg := &dns.Msg{}
	err := msg.Unpack(queryData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DNS query: %v", err)
	}
	return msg, nil
}

// BuildDNSResponse builds a DNS response from records
func (dh *DNSHijacker) BuildDNSResponse(query *dns.Msg, records []DNSRecord) *dns.Msg {
	response := &dns.Msg{}
	response.SetReply(query)
	response.Authoritative = true

	if len(records) == 0 {
		// No records found, return NXDOMAIN
		response.SetRcode(query, dns.RcodeNameError)
		return response
	}

	// Get the question
	if len(query.Question) == 0 {
		return response
	}

	question := query.Question[0]

	// Build answer section
	for _, record := range records {
		for _, value := range record.Values {
			var rrHeader dns.RR_Header
			rrHeader.Name = question.Name
			rrHeader.Rrtype = question.Qtype
			rrHeader.Class = question.Qclass
			rrHeader.Ttl = record.TTL

			var rr dns.RR

			switch question.Qtype {
			case dns.TypeA:
				ip, err := parseIP(value)
				if err != nil {
					dh.logger.Warn("Skipping invalid record value", "type", "A")
					continue
				}
				rr = &dns.A{
					Hdr: rrHeader,
					A:   ip,
				}
			case dns.TypeAAAA:
				ip, err := parseIPv6(value)
				if err != nil {
					dh.logger.Warn("Skipping invalid record value", "type", "AAAA")
					continue
				}
				rr = &dns.AAAA{
					Hdr:  rrHeader,
					AAAA: ip,
				}
			case dns.TypeCNAME:
				target, err := normalizeDomainValue(value)
				if err != nil {
					dh.logger.Warn("Skipping invalid record value", "type", "CNAME")
					continue
				}
				rr = &dns.CNAME{
					Hdr:    rrHeader,
					Target: target,
				}
			case dns.TypeTXT:
				chunks, err := splitTXTValue(value)
				if err != nil {
					dh.logger.Warn("Skipping invalid record value", "type", "TXT", "value_length", len(value))
					continue
				}
				rr = &dns.TXT{
					Hdr: rrHeader,
					Txt: chunks,
				}
			case dns.TypeMX:
				preference, host, err := parseMXValue(value)
				if err != nil {
					dh.logger.Warn("Skipping invalid record value", "type", "MX")
					continue
				}
				rr = &dns.MX{
					Hdr:        rrHeader,
					Preference: preference,
					Mx:         host,
				}
			default:
				// Unsupported record type, skip
				continue
			}

			if rr != nil {
				response.Answer = append(response.Answer, rr)
			}
		}
	}

	return response
}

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

// API Request/Response structures
type APIRequest struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	TTL    uint32   `json:"ttl"`
	Values []string `json:"values"`
}

type APIResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

type APIRecord struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	TTL    uint32   `json:"ttl"`
	Values []string `json:"values"`
}

// APIHandler handles HTTP API requests for record management
func (dh *DNSHijacker) APIHandler(w http.ResponseWriter, r *http.Request) {
	// Set JSON response headers
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	origin := dh.allowedOrigin
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

	// Handle preflight request
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}
	if dh.apiToken != "" {
		provided := r.Header.Get("Authorization")
		expected := "Bearer " + dh.apiToken
		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="dns records"`)
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(APIResponse{Success: false, Message: "authentication required"})
			return
		}
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestSize)
		defer r.Body.Close()
	}

	switch r.Method {
	case http.MethodGet:
		dh.handleAPIGet(w, r)
	case http.MethodPost:
		dh.handleAPIPost(w, r)
	case http.MethodPut:
		dh.handleAPIPut(w, r)
	case http.MethodDelete:
		dh.handleAPIDelete(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
	}
}

// handleAPIGet handles GET requests - retrieve records
func (dh *DNSHijacker) handleAPIGet(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	recordType := strings.TrimSpace(r.URL.Query().Get("type"))

	if name == "" && recordType == "" {
		// List all records
		dh.handleListAllRecords(w)
		return
	}

	if name == "" || recordType == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: "Both 'name' and 'type' query parameters are required",
		})
		return
	}

	records := dh.GetRecords(name, recordType)
	if len(records) == 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: fmt.Sprintf("No record found for %s %s", name, recordType),
		})
		return
	}

	// Convert to API response format
	apiRecords := make([]APIRecord, len(records))
	for i, r := range records {
		apiRecords[i] = APIRecord{
			Name:   r.Name,
			Type:   r.Type,
			TTL:    r.TTL,
			Values: r.Values,
		}
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: "Records retrieved successfully",
		Data:    apiRecords,
	})
}

// handleListAllRecords lists all records in the hijacker.
//
// POST appends to the stored record list, so several entries can share the same
// name and type. They are merged here into a single APIRecord whose values are
// concatenated and whose TTL is the largest TTL among the merged entries.
func (dh *DNSHijacker) handleListAllRecords(w http.ResponseWriter) {
	dh.mu.RLock()
	defer dh.mu.RUnlock()

	merged := make(map[string]APIRecord, len(dh.records))
	for key, recordList := range dh.records {
		if len(recordList) == 0 {
			continue
		}
		agg := APIRecord{
			Name: recordList[0].Name,
			Type: recordList[0].Type,
		}
		for _, record := range recordList {
			agg.Values = append(agg.Values, record.Values...)
			if record.TTL > agg.TTL {
				agg.TTL = record.TTL
			}
		}
		merged[key] = agg
	}

	allRecords := make([]APIRecord, 0, len(merged))
	for _, record := range merged {
		allRecords = append(allRecords, record)
	}
	sort.Slice(allRecords, func(i, j int) bool {
		nameI, nameJ := strings.ToLower(allRecords[i].Name), strings.ToLower(allRecords[j].Name)
		if nameI == nameJ {
			return allRecords[i].Type < allRecords[j].Type
		}
		return nameI < nameJ
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: fmt.Sprintf("Retrieved %d records", len(allRecords)),
		Data:    allRecords,
	})
}

// Read the entire bounded body before decoding so trailing bytes cannot bypass
// the size limit or allow a mutation before a later read error.
func decodeAPIRequest(r *http.Request, req *APIRequest) error {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return fmt.Errorf("request body must be a single JSON object")
	}
	return json.Unmarshal(body, req)
}

func requestBodyErrorStatus(err error) int {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

// handleAPIPost handles POST requests - add or append records.
func (dh *DNSHijacker) handleAPIPost(w http.ResponseWriter, r *http.Request) {
	var req APIRequest
	err := decodeAPIRequest(r, &req)
	if err != nil {
		w.WriteHeader(requestBodyErrorStatus(err))
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request body: %v", err),
		})
		return
	}

	// Validate request
	if err := validateAPIRequest(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: err.Error(),
		})
		return
	}

	// Add record
	record := DNSRecord{
		Name:   strings.TrimSuffix(req.Name, "."),
		Type:   req.Type,
		TTL:    req.TTL,
		Values: req.Values,
	}

	if err := dh.AddRecord(record); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{Success: false, Message: err.Error()})
		return
	}
	dh.logger.Info("Records API mutation", "operation", "add", "type", record.Type, "value_count", len(record.Values))

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: "Record added successfully",
		Data: APIRecord{
			Name:   record.Name,
			Type:   record.Type,
			TTL:    record.TTL,
			Values: record.Values,
		},
	})
}

// handleAPIPut handles PUT requests - replace records
func (dh *DNSHijacker) handleAPIPut(w http.ResponseWriter, r *http.Request) {
	var req APIRequest
	err := decodeAPIRequest(r, &req)
	if err != nil {
		w.WriteHeader(requestBodyErrorStatus(err))
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: fmt.Sprintf("Invalid request body: %v", err),
		})
		return
	}

	// Validate request
	if err := validateAPIRequest(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: err.Error(),
		})
		return
	}

	record := DNSRecord{
		Name:   strings.TrimSuffix(req.Name, "."),
		Type:   req.Type,
		TTL:    req.TTL,
		Values: req.Values,
	}

	if err := dh.ReplaceRecord(record); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{Success: false, Message: err.Error()})
		return
	}
	dh.logger.Info("Records API mutation", "operation", "replace", "type", record.Type, "value_count", len(record.Values))

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: "Record replaced successfully",
		Data: APIRecord{
			Name:   record.Name,
			Type:   record.Type,
			TTL:    record.TTL,
			Values: record.Values,
		},
	})
}

// handleAPIDelete handles DELETE requests - remove records
func (dh *DNSHijacker) handleAPIDelete(w http.ResponseWriter, r *http.Request) {
	// Get name and type from query parameters
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	recordType := strings.TrimSpace(r.URL.Query().Get("type"))

	if name == "" || recordType == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: "Both 'name' and 'type' query parameters are required",
		})
		return
	}

	deleted := dh.DeleteRecordByNameAndType(name, recordType)
	if !deleted {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(APIResponse{
			Success: false,
			Message: fmt.Sprintf("Record not found: %s %s", name, recordType),
		})
		return
	}

	dh.logger.Info("Records API mutation", "operation", "delete", "type", strings.ToUpper(recordType), "value_count", 0)

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: fmt.Sprintf("Record deleted successfully: %s %s", name, recordType),
	})
}

// DeleteRecordByNameAndType deletes records by name and type
func (dh *DNSHijacker) DeleteRecordByNameAndType(name string, recordType string) bool {
	dh.mu.Lock()
	defer dh.mu.Unlock()

	// Normalize name and type
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	recordType = strings.ToUpper(recordType)

	key := fmt.Sprintf("%s:%s", name, recordType)

	// Check if key exists
	if _, exists := dh.records[key]; !exists {
		return false
	}

	// Delete the key
	delete(dh.records, key)
	return true
}

// validateAPIRequest validates the API request
func validateAPIRequest(req *APIRequest) error {
	if strings.TrimSpace(req.Name) == "" {
		return fmt.Errorf("'name' field is required")
	}
	if strings.TrimSpace(req.Type) == "" {
		return fmt.Errorf("'type' field is required")
	}
	if len(req.Values) == 0 {
		return fmt.Errorf("'values' array must not be empty")
	}
	if req.TTL == 0 {
		req.TTL = 300 // Default TTL
	}
	record := DNSRecord{Name: req.Name, Type: req.Type, TTL: req.TTL, Values: append([]string(nil), req.Values...)}
	if err := validateDNSRecord(&record); err != nil {
		return err
	}
	req.Name, req.Type, req.Values = record.Name, record.Type, record.Values
	return nil
}

// Helper functions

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

// normalizeDomainValue validates a configured domain value and returns it as a
// fully qualified name. miekg/dns refuses to pack record values that are not
// FQDN-terminated ("dns: domain must be fully qualified"), so CNAME and MX
// targets have to be normalized before they are put into a response.
func normalizeDomainValue(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("empty domain name")
	}
	if !dns.IsFqdn(value) {
		value = dns.Fqdn(value)
	}
	if _, ok := dns.IsDomainName(value); !ok {
		return "", fmt.Errorf("invalid domain name %q", value)
	}
	return value, nil
}

// maxTXTChunkLen is the maximum length of a single <character-string> in a TXT
// record (RFC 1035 section 3.3).
const maxTXTChunkLen = 255

// maxTXTRdataLen is the maximum total length of a TXT RDATA field, including
// the length byte of every <character-string>.
const maxTXTRdataLen = 65535

// splitTXTValue splits a TXT value into <character-string>s of at most
// maxTXTChunkLen bytes each. Long values (DKIM keys, SPF policies, ...) are
// carried as several strings inside a single TXT record, which is how resolvers
// expect them to be chunked. Multi-byte UTF-8 runes are never split.
func splitTXTValue(value string) ([]string, error) {
	chunks := make([]string, 0, len(value)/maxTXTChunkLen+1)
	remaining := value
	for len(remaining) > maxTXTChunkLen {
		cut := maxTXTChunkLen
		// remaining[cut] starts the next chunk; move the cut back if it would
		// split a multi-byte UTF-8 rune.
		for cut > 0 && !utf8.RuneStart(remaining[cut]) {
			cut--
		}
		if cut == 0 {
			cut = maxTXTChunkLen
		}
		chunks = append(chunks, remaining[:cut])
		remaining = remaining[cut:]
	}
	chunks = append(chunks, remaining)

	// RDATA is the payload plus one length byte per chunk.
	if rdataLen := len(value) + len(chunks); rdataLen > maxTXTRdataLen {
		return nil, fmt.Errorf("value needs %d bytes of RDATA, limit is %d", rdataLen, maxTXTRdataLen)
	}
	return chunks, nil
}

// parseMXValue parses an MX record value in "<preference> <host>" form.
func parseMXValue(value string) (uint16, string, error) {
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("expected \"<preference> <host>\", got %q", value)
	}
	preference, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("invalid preference %q: %v", parts[0], err)
	}
	host, err := normalizeDomainValue(parts[1])
	if err != nil {
		return 0, "", err
	}
	return uint16(preference), host, nil
}

// parseIP parses a string IPv4 address
func parseIP(ipStr string) (net.IP, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	return ip, nil
}

// parseIPv6 parses a string IPv6 address
func parseIPv6(ipStr string) (net.IP, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() != nil {
		return nil, fmt.Errorf("invalid IPv6 address: %s", ipStr)
	}
	return ip, nil
}
