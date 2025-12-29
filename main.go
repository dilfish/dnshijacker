package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

const (
	defaultPort   = ":8080"
	defaultConfig = "dns_config.json"
	defaultDNSAPI = "https://dns.google/dns-query"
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
	flag.Parse()

	// Create logger
	logger := log.New(os.Stdout, "[DNSHijacker] ", log.LstdFlags|log.Lshortfile)

	// Always create hijacker instance
	hijacker := NewDNSHijacker(logger)
	hijacker.dnsApi = defaultDNSAPI

	// Load config file if hijacking is enabled
	if *useHijacker {
		if err := hijacker.LoadConfig(*configPath); err != nil {
			logger.Printf("Warning: Failed to load config file: %v", err)
		} else {
			logger.Printf("DNS hijacking enabled with config: %s", *configPath)
		}
	} else {
		logger.Printf("DNS hijacking is DISABLED (use -hijack flag to enable)")
	}

	// Register handlers
	http.Handle("/dns-query", hijacker)
	http.HandleFunc("/api/records", hijacker.APIHandler)
	http.HandleFunc("/health", healthCheckHandler)

	// Redirect root to health check
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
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

	err := http.ListenAndServe(*port, nil)
	if err != nil {
		logger.Fatalf("Server failed to start: %v", err)
	}
}
