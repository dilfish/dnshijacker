package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveAPITokenSources(t *testing.T) {
	tests := []struct {
		name       string
		flagValue  string
		envValue   string
		wantToken  string
		wantSource tokenSource
	}{
		{name: "none", wantSource: tokenSourceNone},
		{name: "flag", flagValue: "flag-token", wantToken: "flag-token", wantSource: tokenSourceFlag},
		{name: "environment", envValue: "env-token", wantToken: "env-token", wantSource: tokenSourceEnv},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, source, err := resolveAPIToken(tt.flagValue, tt.envValue, "")
			if err != nil {
				t.Fatalf("resolveAPIToken() error = %v", err)
			}
			if token != tt.wantToken || source != tt.wantSource {
				t.Fatalf("resolveAPIToken() = (%q, %q), want (%q, %q)", token, source, tt.wantToken, tt.wantSource)
			}
		})
	}
}

func TestResolveAPITokenRejectsConflictingSources(t *testing.T) {
	path := writeTokenFile(t, "file-token")
	tests := []struct {
		flagValue string
		envValue  string
		filePath  string
	}{
		{flagValue: "flag-token", envValue: "env-token"},
		{flagValue: "flag-token", filePath: path},
		{envValue: "env-token", filePath: path},
		{flagValue: "flag-token", envValue: "env-token", filePath: path},
	}
	for _, tt := range tests {
		if _, source, err := resolveAPIToken(tt.flagValue, tt.envValue, tt.filePath); err == nil || source != tokenSourceNone {
			t.Fatalf("resolveAPIToken(%q, %q, %q) source = %q, error = %v; want conflict error", tt.flagValue, tt.envValue, tt.filePath, source, err)
		}
	}
}

func TestResolveAPITokenFileNewlineHandling(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "no newline", data: "secret", want: "secret"},
		{name: "LF", data: "secret\n", want: "secret"},
		{name: "CRLF", data: "secret\r\n", want: "secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, source, err := resolveAPIToken("", "", writeTokenFile(t, tt.data))
			if err != nil {
				t.Fatalf("resolveAPIToken() error = %v", err)
			}
			if token != tt.want || source != tokenSourceFile {
				t.Fatalf("resolveAPIToken() = (%q, %q), want (%q, %q)", token, source, tt.want, tokenSourceFile)
			}
		})
	}
}

func TestResolveAPITokenRejectsInvalidTokens(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{name: "leading whitespace", token: " secret"},
		{name: "trailing whitespace", token: "secret "},
		{name: "tab control", token: "sec\tret"},
		{name: "newline control", token: "sec\nret"},
		{name: "unicode control", token: "sec\u0085ret"},
		{name: "too large", token: strings.Repeat("x", maxAPITokenBytes+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := resolveAPIToken(tt.token, "", ""); err == nil {
				t.Fatal("resolveAPIToken() error = nil, want validation error")
			}
		})
	}
}

func TestResolveAPITokenRejectsInvalidFiles(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "empty", data: ""},
		{name: "newline only", data: "\n"},
		{name: "remaining trailing newline", data: "secret\n\n"},
		{name: "too large token", data: strings.Repeat("x", maxAPITokenBytes+1)},
		{name: "too large file", data: strings.Repeat("x", maxTokenFileBytes+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := resolveAPIToken("", "", writeTokenFile(t, tt.data)); err == nil {
				t.Fatal("resolveAPIToken() error = nil, want validation error")
			}
		})
	}
}

func TestResolveAPITokenFileErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-secret")
	if _, _, err := resolveAPIToken("", "", missing); err == nil {
		t.Fatal("resolveAPIToken() missing file error = nil")
	}

	directory := t.TempDir()
	if _, _, err := resolveAPIToken("", "", directory); err == nil {
		t.Fatal("resolveAPIToken() directory error = nil")
	}
}

func TestResolveAPITokenErrorsDoNotLeakToken(t *testing.T) {
	secret := "highly-sensitive-token"
	_, _, err := resolveAPIToken(secret+"\n", "", "")
	if err == nil {
		t.Fatal("resolveAPIToken() error = nil")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("resolveAPIToken() error leaks token: %v", err)
	}
}

func writeTokenFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api-token")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return path
}
