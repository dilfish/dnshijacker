package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// APIConfigHandler exports a point-in-time configuration snapshot. It never
// writes the configuration to disk.
func (dh *DNSHijacker) APIConfigHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	origin := dh.allowedOrigin
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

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
			_ = json.NewEncoder(w).Encode(APIResponse{Success: false, Message: "authentication required"})
			return
		}
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(APIResponse{Success: false, Message: "Method not allowed"})
		return
	}

	config := dh.configSnapshot()
	w.Header().Set("Content-Disposition", `attachment; filename="dns_config.json"`)
	_ = json.NewEncoder(w).Encode(config)
}

// configSnapshot copies every original record entry while holding the read
// lock, then performs deterministic ordering after releasing it.
func (dh *DNSHijacker) configSnapshot() ConfigFile {
	dh.mu.RLock()
	dnsAPI := dh.dnsApi
	recordCount := 0
	for _, entries := range dh.records {
		recordCount += len(entries)
	}
	records := make([]DNSRecord, 0, recordCount)
	for _, entries := range dh.records {
		for _, record := range entries {
			record.Values = append([]string(nil), record.Values...)
			records = append(records, record)
		}
	}
	dh.mu.RUnlock()

	if dnsAPI == "" {
		dnsAPI = defaultDNSAPI
	}
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i], records[j]
		if nameA, nameB := strings.ToLower(a.Name), strings.ToLower(b.Name); nameA != nameB {
			return nameA < nameB
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.TTL != b.TTL {
			return a.TTL < b.TTL
		}
		return compareStringSlices(a.Values, b.Values) < 0
	})
	return ConfigFile{DnsApi: dnsAPI, Records: records}
}

func compareStringSlices(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}
