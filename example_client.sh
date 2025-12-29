#!/bin/bash

# DNS over HTTP Client Examples
# This script demonstrates how to use the dnshijacker server

set -e

# Configuration
DOH_SERVER="${DOH_SERVER:-http://localhost:8080}"
DOH_ENDPOINT="${DOH_SERVER}/dns-query"

echo "========================================"
echo "DNS over HTTP Client Examples"
echo "========================================"
echo "Target: $DOH_ENDPOINT"
echo ""

# Function to check server health
check_health() {
    echo "1. Checking server health..."
    curl -s "${DOH_SERVER}/health" | jq . || echo "Failed to connect to server"
    echo ""
}

# Function to query DNS using POST with dig
query_dns_dig() {
    local domain=$1
    echo "2. Querying DNS for $domain using dig..."
    
    # Create a DNS query using dig
    # We'll use dig to generate the query, send it, and parse the response
    
    # First, let's create a simple query using drill or dig if available
    if command -v drill &> /dev/null; then
        # Use drill to create query
        local query=$(drill -Q $domain 2>/dev/null | head -c -1 | base64 -w0)
        echo "Query: $query"
    else
        echo "Note: drill not found, showing example instead"
        echo "To use this with drill: drill -Q example.com | base64"
    fi
    echo ""
}

# Function to test GET request with base64url query
test_get_request() {
    echo "3. Testing GET request with base64url-encoded query..."
    
    # This is a simple DNS query for "example.com" in base64url format
    local query="AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
    
    echo "Sending query: $query"
    curl -s "${DOH_ENDPOINT}?dns=${query}" \
        -H "Accept: application/dns-message" \
        -o /tmp/response.bin 2>&1 || echo "Query failed"
    
    # Check if we got a response
    if [ -f /tmp/response.bin ] && [ -s /tmp/response.bin ]; then
        echo "Response received: $(wc -c < /tmp/response.bin) bytes"
        echo "Response (hex): $(xxd -p /tmp/response.bin | head -c 80)..."
    else
        echo "No response received"
    fi
    echo ""
}

# Function to test POST request
test_post_request() {
    echo "4. Testing POST request..."
    
    # Create a simple DNS query binary
    # This is the same query as above: "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" in base64
    echo -n "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" | base64 -d > /tmp/query.bin
    
    echo "Sending DNS query from /tmp/query.bin..."
    curl -s -X POST \
        --data-binary @/tmp/query.bin \
        -H "Content-Type: application/dns-message" \
        "${DOH_ENDPOINT}" \
        -o /tmp/response.bin 2>&1 || echo "Query failed"
    
    # Check if we got a response
    if [ -f /tmp/response.bin ] && [ -s /tmp/response.bin ]; then
        echo "Response received: $(wc -c < /tmp/response.bin) bytes"
        echo "Response (hex): $(xxd -p /tmp/response.bin | head -c 80)..."
    else
        echo "No response received"
    fi
    echo ""
}

# Function to test CORS
test_cors() {
    echo "5. Testing CORS headers..."
    
    response=$(curl -s -X OPTIONS \
        -H "Origin: http://example.com" \
        -i "${DOH_ENDPOINT}" 2>&1)
    
    if echo "$response" | grep -q "Access-Control-Allow-Origin"; then
        echo "✓ CORS headers are present"
        echo "$response" | grep "Access-Control"
    else
        echo "✗ CORS headers are missing"
    fi
    echo ""
}

# Function to show Python example
show_python_example() {
    echo "6. Python Example:"
    cat << 'EOF'
#!/usr/bin/env python3
import requests
import base64

# Simple DNS query for example.com (A record)
query_base64 = "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"

# Method 1: GET request
response = requests.get(
    'http://localhost:8080/dns-query',
    params={'dns': query_base64},
    headers={'Accept': 'application/dns-message'}
)
print("GET Response Status:", response.status_code)
print("Response bytes:", len(response.content))

# Method 2: POST request
query_binary = base64.b64decode(query_base64)
response = requests.post(
    'http://localhost:8080/dns-query',
    data=query_binary,
    headers={'Content-Type': 'application/dns-message'}
)
print("POST Response Status:", response.status_code)
print("Response bytes:", len(response.content))
EOF
    echo ""
}

# Function to show curl examples
show_curl_examples() {
    echo "7. Useful curl commands:"
    cat << 'EOF'
# Health check
curl http://localhost:8080/health

# GET request
curl "http://localhost:8080/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"

# POST request with binary data
echo -n "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" | base64 -d | \
  curl -X POST \
    --data-binary @- \
    -H "Content-Type: application/dns-message" \
    http://localhost:8080/dns-query \
    -o response.bin

# View response in hex
xxd response.bin
EOF
    echo ""
}

# Main execution
main() {
    check_health
    query_dns_dig "example.com"
    test_get_request
    test_post_request
    test_cors
    show_python_example
    show_curl_examples
    
    echo "========================================"
    echo "Examples completed!"
    echo "========================================"
}

# Run main function
main
