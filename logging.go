package main

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func configuredLogger(out io.Writer, level, format string) (*slog.Logger, error) {
	var threshold slog.Level
	switch strings.ToLower(level) {
	case "debug":
		threshold = slog.LevelDebug
	case "info":
		threshold = slog.LevelInfo
	case "warn":
		threshold = slog.LevelWarn
	case "error":
		threshold = slog.LevelError
	default:
		return nil, fmt.Errorf("log-level must be debug, info, warn or error")
	}
	options := &slog.HandlerOptions{Level: threshold}
	switch strings.ToLower(format) {
	case "text":
		return slog.New(slog.NewTextHandler(out, options)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(out, options)), nil
	default:
		return nil, fmt.Errorf("log-format must be text or json")
	}
}

func (dh *DNSHijacker) shouldLogQuery() bool {
	if !dh.queryLog {
		return false
	}
	every := dh.queryLogEvery
	if every == 0 {
		every = 1
	}
	return (dh.queryCounter.Add(1)-1)%every == 0
}

func (dh *DNSHijacker) logQuery(question dns.Question, source string, rcode int, started time.Time) {
	qtype := dns.TypeToString[question.Qtype]
	if qtype == "" {
		qtype = fmt.Sprintf("TYPE%d", question.Qtype)
	}
	attributes := []any{"qtype", qtype, "source", source, "rcode", dns.RcodeToString[rcode], "duration_ms", float64(time.Since(started).Microseconds()) / 1000}
	if dh.logQueryNames {
		attributes = append(attributes, "qname", question.Name)
	}
	dh.logger.Info("DNS query", attributes...)
}
