package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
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
	os.Exit(run())
}

func run() int {
	// Parse command line flags
	configPath := flag.String("config", defaultConfig, "Path to DNS configuration file")
	port := flag.String("port", defaultPort, "Port to listen on")
	adminAddr := flag.String("admin-address", defaultAdminAddr, "Records API listen address; empty disables the management server")
	useHijacker := flag.Bool("hijack", true, "Enable DNS hijacking (load records from config file)")
	apiToken := flag.String("api-token", defaultAPIToken, "Bearer token required for /api/records; empty disables API authentication")
	corsOrigin := flag.String("cors-origin", defaultCORSOrigin, "Allowed CORS origin")
	logLevel := flag.String("log-level", "info", "Log level: debug, info, warn or error")
	logFormat := flag.String("log-format", "text", "Log format: text or json")
	queryLog := flag.Bool("query-log", false, "Enable DNS query logs at info level")
	queryEvery := flag.Uint64("query-log-every", 1, "Log every Nth query when query logging is enabled; must be positive")
	queryNames := flag.Bool("log-query-names", false, "Include domain names in query logs")
	maxConcurrent := flag.Int("max-concurrent", 256, "Maximum concurrent DNS requests; zero disables the limit")
	rateLimit := flag.Float64("rate-limit", 100, "DNS requests per second allowed per client IP; zero disables rate limiting")
	rateBurst := flag.Int("rate-burst", 200, "Per-client DNS rate-limit burst; zero disables rate limiting")
	apiTokenFile := flag.String("api-token-file", "", "Read the records API Bearer token from a file")
	flag.Parse()

	// Create logger
	logger, err := configuredLogger(os.Stdout, *logLevel, *logFormat)
	if err != nil {
		slog.New(slog.NewTextHandler(os.Stderr, nil)).Error("Invalid logging configuration", "error", err)
		return 1
	}
	if *queryEvery == 0 {
		logger.Error("query-log-every must be positive")
		return 1
	}
	if err := validateLimits(*maxConcurrent, *rateLimit, *rateBurst); err != nil {
		logger.Error("Invalid request limits", "error", err)
		return 1
	}
	token, tokenSource, err := resolveAPIToken(*apiToken, os.Getenv("DNSHIJACKER_API_TOKEN"), *apiTokenFile)
	if err != nil {
		logger.Error("Invalid API token configuration", "error", err)
		return 1
	}
	if tokenSource == tokenSourceFlag {
		logger.Warn("Command-line API tokens may be visible to other processes; prefer DNSHIJACKER_API_TOKEN or -api-token-file")
	}
	logger.Debug("Logging configured", "query_log", *queryLog, "query_log_every", *queryEvery, "query_names", *queryNames)

	// Always create hijacker instance
	hijacker := newDNSHijacker(logger)
	hijacker.dnsApi = defaultDNSAPI
	hijacker.apiToken = token
	hijacker.allowedOrigin = *corsOrigin
	hijacker.queryLog = *queryLog
	hijacker.queryLogEvery = *queryEvery
	hijacker.logQueryNames = *queryNames
	if *maxConcurrent > 0 {
		hijacker.requestSlots = make(chan struct{}, *maxConcurrent)
	}
	hijacker.requestLimiter = newRequestLimiter(*rateLimit, *rateBurst)
	if err := validateAdminAddress(*adminAddr, token); err != nil {
		logger.Error("Invalid management listener", "error", err)
		return 1
	}

	// Load config file if hijacking is enabled
	if err := hijacker.initialize(*configPath, *useHijacker); err != nil {
		logger.Error("Failed to initialize DNS configuration", "error", err)
		return 1
	}
	if !*useHijacker {
		logger.Info("DNS hijacking is disabled")
	}

	servers := []*http.Server{newHTTPServer(*port, dnsMux(hijacker))}
	logger.Info("DNS listener configured", "address", *port)
	if *adminAddr != "" {
		servers = append(servers, newHTTPServer(*adminAddr, adminMux(hijacker)))
		logger.Info("Management listener configured", "address", *adminAddr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveServers(ctx, servers); err != nil {
		logger.Error("Server failed", "error", err)
		return 1
	}
	logger.Info("Servers stopped")
	return 0
}
