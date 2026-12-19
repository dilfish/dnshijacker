package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenSource string

const (
	tokenSourceNone tokenSource = "none"
	tokenSourceFlag tokenSource = "flag"
	tokenSourceEnv  tokenSource = "env"
	tokenSourceFile tokenSource = "file"
)

const (
	maxAPITokenBytes  = 4096
	maxTokenFileBytes = 64 * 1024
)

// resolveAPIToken selects and validates exactly one configured token source.
// Empty source values mean that source was not configured.
func resolveAPIToken(flagValue, envValue, filePath string) (string, tokenSource, error) {
	sources := 0
	if flagValue != "" {
		sources++
	}
	if envValue != "" {
		sources++
	}
	if filePath != "" {
		sources++
	}

	if sources > 1 {
		return "", tokenSourceNone, errors.New("API token must be configured from only one source")
	}
	if sources == 0 {
		return "", tokenSourceNone, nil
	}

	if flagValue != "" {
		if err := validateAPIToken(flagValue); err != nil {
			return "", tokenSourceNone, fmt.Errorf("invalid API token from flag: %w", err)
		}
		return flagValue, tokenSourceFlag, nil
	}
	if envValue != "" {
		if err := validateAPIToken(envValue); err != nil {
			return "", tokenSourceNone, fmt.Errorf("invalid API token from environment: %w", err)
		}
		return envValue, tokenSourceEnv, nil
	}

	token, err := readAPITokenFile(filePath)
	if err != nil {
		return "", tokenSourceNone, err
	}
	if err := validateAPIToken(token); err != nil {
		return "", tokenSourceNone, fmt.Errorf("invalid API token from file: %w", err)
	}
	return token, tokenSourceFile, nil
}

func readAPITokenFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read API token file: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("stat API token file: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("API token file is a directory")
	}

	contents, err := io.ReadAll(io.LimitReader(file, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read API token file: %w", err)
	}
	if len(contents) > maxTokenFileBytes {
		return "", fmt.Errorf("API token file exceeds %d bytes", maxTokenFileBytes)
	}

	if len(contents) > 0 && contents[len(contents)-1] == '\n' {
		contents = contents[:len(contents)-1]
		if len(contents) > 0 && contents[len(contents)-1] == '\r' {
			contents = contents[:len(contents)-1]
		}
	}
	return string(contents), nil
}

func validateAPIToken(token string) error {
	if token == "" {
		return errors.New("token is empty")
	}
	if len(token) > maxAPITokenBytes {
		return fmt.Errorf("token exceeds %d bytes", maxAPITokenBytes)
	}
	if strings.TrimSpace(token) != token {
		return errors.New("token has leading or trailing whitespace")
	}
	for len(token) > 0 {
		r, size := utf8.DecodeRuneInString(token)
		if unicode.IsControl(r) {
			return errors.New("token contains a control character")
		}
		token = token[size:]
	}
	return nil
}
