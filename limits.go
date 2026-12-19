package main

import (
	"fmt"
	"mime"
	"net"
	"net/http"
	"sync"
	"time"
)

type clientBucket struct {
	tokens float64
	last   time.Time
	seen   time.Time
}

type requestLimiter struct {
	mu          sync.Mutex
	rate        float64
	burst       float64
	clients     map[string]*clientBucket
	lastCleanup time.Time
}

const maxRateLimitClients = 65536

func newRequestLimiter(rate float64, burst int) *requestLimiter {
	if rate <= 0 || burst <= 0 {
		return nil
	}
	return &requestLimiter{rate: rate, burst: float64(burst), clients: make(map[string]*clientBucket), lastCleanup: time.Now()}
}

func (l *requestLimiter) allow(key string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastCleanup) >= time.Minute {
		for key, bucket := range l.clients {
			if now.Sub(bucket.seen) > 10*time.Minute {
				delete(l.clients, key)
			}
		}
		l.lastCleanup = now
	}
	bucket := l.clients[key]
	if bucket == nil {
		if len(l.clients) >= maxRateLimitClients {
			return false
		}
		bucket = &clientBucket{tokens: l.burst, last: now}
		l.clients[key] = bucket
	}
	bucket.tokens += now.Sub(bucket.last).Seconds() * l.rate
	if bucket.tokens > l.burst {
		bucket.tokens = l.burst
	}
	bucket.last, bucket.seen = now, now
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

func requestClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (dh *DNSHijacker) acquireRequest(w http.ResponseWriter, r *http.Request) (func(), bool) {
	if !dh.requestLimiter.allow(requestClientIP(r), time.Now()) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return nil, false
	}
	if dh.requestSlots == nil {
		return func() {}, true
	}
	select {
	case dh.requestSlots <- struct{}{}:
		return func() { <-dh.requestSlots }, true
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Server is busy", http.StatusTooManyRequests)
		return nil, false
	}
}

func validateLimits(concurrent int, rate float64, burst int) error {
	if concurrent < 0 {
		return fmt.Errorf("max-concurrent must not be negative")
	}
	if rate < 0 {
		return fmt.Errorf("rate-limit must not be negative")
	}
	if burst < 0 {
		return fmt.Errorf("rate-burst must not be negative")
	}
	if (rate == 0) != (burst == 0) {
		return fmt.Errorf("rate-limit and rate-burst must both be zero or both be positive")
	}
	return nil
}

func normalizeMediaType(value string) string {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return ""
	}
	return mediaType
}
