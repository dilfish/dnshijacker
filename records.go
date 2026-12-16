package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/miekg/dns"
)

func recordKey(name, recordType string) string {
	return strings.ToLower(dns.Fqdn(strings.TrimSpace(name))) + ":" + strings.ToUpper(strings.TrimSpace(recordType))
}

func cloneRecords(records []DNSRecord) []DNSRecord {
	result := append([]DNSRecord(nil), records...)
	for i := range result {
		result[i].Values = append([]string(nil), result[i].Values...)
	}
	return result
}

// ReplaceRecord validates and replaces an RRset under a single write lock.
func (dh *DNSHijacker) ReplaceRecord(record DNSRecord) error {
	return dh.storeRecord(record, true)
}

func (dh *DNSHijacker) storeRecord(record DNSRecord, replace bool) error {
	record.Values = append([]string(nil), record.Values...)
	if err := validateDNSRecord(&record); err != nil {
		return err
	}
	dh.mu.Lock()
	defer dh.mu.Unlock()
	candidate := make(map[string][]DNSRecord, len(dh.records)+1)
	for key, records := range dh.records {
		candidate[key] = records
	}
	key := recordKey(record.Name, record.Type)
	if replace {
		candidate[key] = []DNSRecord{record}
	} else {
		candidate[key] = append(cloneRecords(candidate[key]), record)
	}
	if err := validateRecordSet(candidate); err != nil {
		return err
	}
	dh.records = candidate
	return nil
}

// localResponse follows only local aliases. An external target is left for the
// client's recursive resolver; no additional upstream query is sent here.
func (dh *DNSHijacker) localResponse(query *dns.Msg) *dns.Msg {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	if dh.hijackDisabled || query.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	response := new(dns.Msg)
	response.SetReply(query)
	response.Authoritative = true
	question := query.Question[0]
	visited := make(map[string]bool)
	for depth := 0; ; depth++ {
		name := strings.ToLower(question.Name)
		if visited[name] || depth > 16 {
			response.Answer = nil
			response.Rcode = dns.RcodeServerFailure
			return response
		}
		visited[name] = true
		records := dh.records[recordKey(name, dns.TypeToString[question.Qtype])]
		q := new(dns.Msg)
		q.SetQuestion(question.Name, question.Qtype)
		if len(records) > 0 {
			answers := dh.BuildDNSResponse(q, records).Answer
			if len(answers) == 0 {
				response.Answer = nil
				response.Rcode = dns.RcodeServerFailure
			} else {
				response.Answer = append(response.Answer, answers...)
			}
			return response
		}
		aliases := dh.records[recordKey(name, "CNAME")]
		if len(aliases) == 0 {
			if len(response.Answer) == 0 {
				return nil
			}
			return response
		}
		q.Question[0].Qtype = dns.TypeCNAME
		answers := dh.BuildDNSResponse(q, aliases).Answer
		if len(answers) != 1 {
			response.Answer = nil
			response.Rcode = dns.RcodeServerFailure
			return response
		}
		if depth == 16 {
			response.Answer = nil
			response.Rcode = dns.RcodeServerFailure
			return response
		}
		response.Answer = append(response.Answer, answers...)
		question.Name = answers[0].(*dns.CNAME).Target
	}
}

// Readiness reports initialization state, not the availability of the upstream.
func (dh *DNSHijacker) readinessHandler(w http.ResponseWriter, r *http.Request) {
	dh.mu.RLock()
	ready := dh.ready
	dh.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	json.NewEncoder(w).Encode(map[string]bool{"ready": ready})
}

func (dh *DNSHijacker) initialize(configPath string, enabled bool) error {
	if enabled {
		return dh.LoadConfig(configPath)
	}
	dh.mu.Lock()
	dh.hijackDisabled = true
	dh.ready = true
	dh.mu.Unlock()
	return nil
}
