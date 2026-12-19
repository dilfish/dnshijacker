package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

func validateAdminAddress(address, token string) error {
	if address == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("admin-address must use host:port syntax")
	}
	if token == "" && host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("a non-loopback admin-address requires -api-token")
		}
	}
	return nil
}

func dnsMux(dh *DNSHijacker) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/dns-query", dh)
	mux.HandleFunc("/health", healthCheckHandler)
	mux.HandleFunc("/healthz", healthCheckHandler)
	mux.HandleFunc("/readyz", dh.readinessHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/health", http.StatusSeeOther)
		} else {
			http.NotFound(w, r)
		}
	})
	return mux
}

func adminMux(dh *DNSHijacker) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/records", dh.APIHandler)
	mux.HandleFunc("/api/config", dh.APIConfigHandler)
	return mux
}

func newHTTPServer(address string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr: address, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
}

// Bind every listener before serving so a management bind failure cannot leave
// a partially started DNS service running. Shut down both on error or signal.
func serveServers(ctx context.Context, servers []*http.Server) error {
	listeners := make([]net.Listener, 0, len(servers))
	defer func() {
		for _, listener := range listeners {
			listener.Close()
		}
	}()
	for _, server := range servers {
		listener, err := net.Listen("tcp", server.Addr)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", server.Addr, err)
		}
		listeners = append(listeners, listener)
	}
	results := make(chan error, len(servers))
	for i, server := range servers {
		go func(server *http.Server, listener net.Listener) {
			results <- server.Serve(listener)
		}(server, listeners[i])
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-results:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdownErrors := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, server := range servers {
		wg.Add(1)
		go func(server *http.Server) {
			defer wg.Done()
			if err := server.Shutdown(shutdownCtx); err != nil {
				server.Close()
				shutdownErrors <- err
			}
		}(server)
	}
	wg.Wait()
	close(shutdownErrors)
	for err := range shutdownErrors {
		serveErr = errors.Join(serveErr, err)
	}
	return serveErr
}
