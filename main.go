package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	defaultPort       = ":8080"
	defaultConfig     = "dns_config.json"
	defaultDNSAPI     = "https://dns.google/dns-query"
	defaultAPIToken   = ""
	defaultCORSOrigin = "*"
)

// healthCheckHandler provides a simple health check endpoint
func healthCheckHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"status":"ok","service":"DNS over HTTP"}`)
}

func main() {
	// Parse command line flags
	configPath := flag.String("config", defaultConfig, "Path to DNS configuration file")
	port := flag.String("port", defaultPort, "Port to listen on")
	useHijacker := flag.Bool("hijack", true, "Enable DNS hijacking (load records from config file)")
	apiToken := flag.String("api-token", defaultAPIToken, "Bearer token required for /api/records; empty disables API authentication")
	corsOrigin := flag.String("cors-origin", defaultCORSOrigin, "Allowed CORS origin")
	flag.Parse()

	// Create logger
	logger := log.New(os.Stdout, "[DNSHijacker] ", log.LstdFlags|log.Lshortfile)

	// Always create hijacker instance
	hijacker := NewDNSHijacker(logger)
	hijacker.dnsApi = defaultDNSAPI
	hijacker.apiToken = *apiToken
	hijacker.allowedOrigin = *corsOrigin

	// Load config file if hijacking is enabled
	if err := hijacker.initialize(*configPath, *useHijacker); err != nil {
		logger.Fatalf("Failed to initialize DNS configuration: %v", err)
	}
	if !*useHijacker {
		logger.Printf("DNS hijacking is DISABLED (use -hijack flag to enable)")
	}

	// Register handlers on a private mux so server timeouts and graceful shutdown
	// are controlled explicitly rather than through http.DefaultServeMux.
	mux := http.NewServeMux()
	mux.Handle("/dns-query", hijacker)
	mux.HandleFunc("/api/records", hijacker.APIHandler)
	mux.HandleFunc("/health", healthCheckHandler)
	mux.HandleFunc("/healthz", healthCheckHandler)
	mux.HandleFunc("/readyz", hijacker.readinessHandler)

	// Redirect root to health check
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/health", http.StatusSeeOther)
		} else {
			http.NotFound(w, r)
		}
	})

	logger.Printf("Starting DNS over HTTP server on %s", *port)
	logger.Printf("DNS Query endpoint: http://localhost%s/dns-query", *port)
	logger.Printf("Health check endpoint: http://localhost%s/health", *port)
	logger.Printf("API endpoints available at http://localhost%s/api/records", *port)

	server := &http.Server{
		Addr:              *port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.ListenAndServe()
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-serverErrors:
		if err != nil && err != http.ErrServerClosed {
			logger.Fatalf("Server failed to start: %v", err)
		}
	case sig := <-stop:
		logger.Printf("Received %s, shutting down", sig)
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			logger.Printf("Server shutdown failed: %v", err)
		}
	}
}
