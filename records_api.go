package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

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
