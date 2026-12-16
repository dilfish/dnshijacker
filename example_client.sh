#!/bin/bash

# Requires curl and Python 3. Enable hijacking and configure example.com A locally.
# Set DOH_SERVER only for a server you intend to query.
set -euo pipefail

DOH_SERVER="${DOH_SERVER:-http://127.0.0.1:8080}"
DOH_ENDPOINT="${DOH_SERVER}/dns-query"
QUERY="AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
EXAMPLE_DIR=$(mktemp -d "${PWD}/.example-client.XXXXXX")
trap 'rm -f "$EXAMPLE_DIR/query.bin" "$EXAMPLE_DIR/response.bin"; rmdir "$EXAMPLE_DIR"' EXIT

show_response() {
    python3 -c 'import pathlib, sys; data = pathlib.Path(sys.argv[1]).read_bytes(); print("Response bytes:", len(data)); print("Response (hex):", data.hex())' "$EXAMPLE_DIR/response.bin"
}

echo "Target: $DOH_ENDPOINT"
echo "Requires a locally configured example.com A record; unmatched queries use the upstream."
echo "Ordinary dig uses UDP/TCP DNS and cannot query this HTTP listener."

echo "1. Checking server health..."
curl --fail --silent --show-error --max-time 5 "${DOH_SERVER}/health"
echo ""

echo "2. GET example.com A..."
curl --fail --silent --show-error --max-time 5 -H "Accept: application/dns-message" "${DOH_ENDPOINT}?dns=${QUERY}" --output "$EXAMPLE_DIR/response.bin"
show_response

echo "3. POST example.com A..."
python3 -c 'import base64, pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(base64.urlsafe_b64decode(sys.argv[2] + "="))' "$EXAMPLE_DIR/query.bin" "$QUERY"
curl --fail --silent --show-error --max-time 5 --data-binary "@$EXAMPLE_DIR/query.bin" -H "Content-Type: application/dns-message" "$DOH_ENDPOINT" --output "$EXAMPLE_DIR/response.bin"
show_response

echo "4. CORS response headers..."
curl --fail --silent --show-error --max-time 5 -X OPTIONS -H "Origin: http://example.com" -D - --output /dev/null "$DOH_ENDPOINT"

echo "Python example (install dependencies with: python3 -m pip install requests dnspython):"
cat << 'EOF'
import base64
import requests
import dns.message

# The server must have example.com A configured locally, with hijacking enabled.
query_base64 = "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
endpoint = "http://127.0.0.1:8080/dns-query"

response = requests.get(
    endpoint,
    params={"dns": query_base64},
    headers={"Accept": "application/dns-message"},
    timeout=5
)
response.raise_for_status()
print(dns.message.from_wire(response.content))

response = requests.post(
    endpoint,
    data=base64.urlsafe_b64decode(query_base64 + "="),
    headers={"Content-Type": "application/dns-message"},
    timeout=5
)
response.raise_for_status()
print(dns.message.from_wire(response.content))
EOF

echo "Useful curl commands (local example.com A record):"
cat << 'EOF'
curl --fail --show-error --max-time 5 http://127.0.0.1:8080/health
curl --fail --show-error --max-time 5 -H "Accept: application/dns-message" "http://127.0.0.1:8080/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" --output response.bin
python3 -c 'import base64, pathlib; pathlib.Path("query.bin").write_bytes(base64.urlsafe_b64decode("AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE="))'
curl --fail --show-error --max-time 5 --data-binary @query.bin -H "Content-Type: application/dns-message" http://127.0.0.1:8080/dns-query --output response.bin
python3 -c 'import pathlib; print(pathlib.Path("response.bin").read_bytes().hex())'
EOF

echo "Examples completed!"
