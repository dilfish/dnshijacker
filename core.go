package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
