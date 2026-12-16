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
)

const (
	defaultPort       = ":8080"
	defaultConfig     = "dns_config.json"
	defaultDNSAPI     = "https://dns.google/dns-query"
	defaultAPIToken   = ""
	defaultCORSOrigin = "*"
	defaultAdminAddr  = "127.0.0.1:8081"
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
	adminAddr := flag.String("admin-address", defaultAdminAddr, "Records API listen address; empty disables the management server")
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
	if err := validateAdminAddress(*adminAddr, *apiToken); err != nil {
		logger.Fatalf("Invalid management listener: %v", err)
	}

	// Load config file if hijacking is enabled
	if err := hijacker.initialize(*configPath, *useHijacker); err != nil {
		logger.Fatalf("Failed to initialize DNS configuration: %v", err)
	}
	if !*useHijacker {
		logger.Printf("DNS hijacking is DISABLED (use -hijack flag to enable)")
	}

	servers := []*http.Server{newHTTPServer(*port, dnsMux(hijacker))}
	logger.Printf("DNS listener: %s", *port)
	if *adminAddr != "" {
		servers = append(servers, newHTTPServer(*adminAddr, adminMux(hijacker)))
		logger.Printf("Management listener: %s", *adminAddr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveServers(ctx, servers); err != nil {
		logger.Fatalf("Server failed: %v", err)
	}
}
