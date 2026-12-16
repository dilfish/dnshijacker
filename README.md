# DNS over HTTP Proxy

A DNS over HTTP (DoH) proxy in Go with optional record hijacking. Queries that match a hijacked record are answered locally; every other query is forwarded to a configurable upstream DoH resolver (Google DNS by default).

## Features

- **RFC 8484 Compliant**: Implements DNS over HTTPS as specified in RFC 8484
- **Dual Protocol Support**: 
  - GET requests with base64url-encoded DNS queries
  - POST requests with DNS messages in the request body
- **Record Hijacking**: Answer A, AAAA, CNAME, TXT and MX queries from `dns_config.json` or the `/api/records` CRUD API
- **Configurable Upstream**: Point `dnsApi` at any RFC 8484 endpoint
- **CORS Enabled**: Allows cross-origin requests for browser-based DNS clients
- **Health Check Endpoint**: Built-in `/health` endpoint for monitoring
- **Suitable for Controlled Environments**: Includes input validation, optional API authentication and graceful shutdown; deployments still need access controls and TLS termination

## Build

```bash
go build -o dnshijacker
```

## Run

```bash
./dnshijacker                                   # hijacking on, reads dns_config.json
./dnshijacker -config /path/to/config.json -port :9999
./dnshijacker -hijack=false                     # pure proxy; independent management listener remains enabled
./dnshijacker -admin-address ""                 # disable the management listener
./dnshijacker -api-token "$DNSHIJACKER_API_TOKEN" -cors-origin https://admin.example.com
```

DNS and health endpoints listen on `:8080` by default. The records API uses a separate management listener at `127.0.0.1:8081`; it is never registered on the DNS listener. Changing `-port` does not change the management address. All enabled listeners must bind successfully before either server starts serving. On a shutdown signal or server failure, both servers shut down gracefully together.

| Flag | Default | Description |
|---|---|---|
| `-config` | `dns_config.json` | Path to the DNS record configuration file |
| `-port` | `:8080` | DNS and health listen address; does not change the management port |
| `-admin-address` | `127.0.0.1:8081` | Separate records API listen address; an empty string disables it |
| `-hijack` | `true` | Load records from the config file; set `false` to run as a pure proxy |
| `-api-token` | empty | Require `Authorization: Bearer <token>` for `/api/records`; mandatory for non-loopback management bindings |
| `-cors-origin` | `*` | Allowed CORS origin for DNS and records endpoints; restrict this in exposed deployments |

## API Endpoints

### DNS Query Endpoint

**Endpoint**: `/dns-query`

#### POST Request (Recommended)

Send a DNS message (wire format) in the request body:

```bash
curl -X POST --data-binary @query.bin -H "Content-Type: application/dns-message" http://localhost:8080/dns-query --output response.bin
```

#### GET Request

Send a base64url-encoded DNS query as a query parameter:

```bash
# Example: Query for example.com
curl "http://localhost:8080/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
```

### Health Check Endpoint

**Endpoint**: `/health`

```bash
curl http://localhost:8080/health
```

Response:
```json
{"status":"ok","service":"DNS over HTTP"}
```

### Records API

**Endpoint**: `http://127.0.0.1:8081/api/records` by default, on the independent management listener. It is independent of `-hijack` and unavailable when `-admin-address ""` disables that listener.

Supports `GET` (list/query), `POST` (append), `PUT` (replace) and `DELETE`.
See [API_DOCS.md](API_DOCS.md) for the full reference.

```bash
curl http://127.0.0.1:8081/api/records
curl -X POST http://127.0.0.1:8081/api/records -H "Content-Type: application/json" -d '{"name":"dev.example.com","type":"A","values":["127.0.0.1"]}'
```

These examples use the default local listener without a token. When `-api-token` is configured, include `-H "Authorization: Bearer $DNSHIJACKER_API_TOKEN"` on API requests. Non-loopback management bindings require a token. Use a TLS reverse proxy for remote access.

Changes made through the API live in memory only: restarting the process drops them and re-loads `dns_config.json` when hijacking is enabled.

## Using with dig

You can use dig with a DNS over HTTP proxy by creating a wrapper script:

```bash
#!/bin/bash
# Convert dig query to DNS-over-HTTP format using dnsperf tools
dig @doh.example.com +https example.com
```

## Using with Python

```python
import requests
import dns.message
import dns.rdatatype

# Create a DNS query
qname = dns.name.from_text('example.com.')
q = dns.message.make_query(qname, dns.rdatatype.A)

# Send to DoH proxy
response = requests.post(
    'http://localhost:8080/dns-query',
    data=q.to_wire(),
    headers={'Content-Type': 'application/dns-message'}
)

# Parse the response
answer = dns.message.from_wire(response.content)
print(answer)
```

## Using with Node.js

```javascript
const http = require('http');
const dns = require('dns');

// Create a DNS query buffer
const queryBuffer = Buffer.from([...]);

const options = {
  hostname: 'localhost',
  port: 8080,
  path: '/dns-query',
  method: 'POST',
  headers: {
    'Content-Type': 'application/dns-message',
    'Content-Length': queryBuffer.length
  }
};

const req = http.request(options, (res) => {
  let data = '';
  res.on('data', (chunk) => {
    data += chunk;
  });
  res.on('end', () => {
    console.log('Response:', data);
  });
});

req.write(queryBuffer);
req.end();
```

## Architecture

### Main Components

1. **`DNSHijacker.ServeHTTP`** (`hijack.go`): DoH handler behind `/dns-query`
   - CORS headers, GET (`?dns=`) and POST (`application/dns-message`) parsing
   - Looks up hijacked records, otherwise forwards to the configured upstream
   - Sets `Cache-Control: max-age=<minimum TTL>` for successful answers, using all ordinary records in Answer, Authority and Additional; OPT is ignored
   - Zero TTL, truncated responses, errors, NXDOMAIN and NODATA use `Cache-Control: no-store`
   - Upstream HTTP `Age` reduces record TTLs before the response and cache lifetime are calculated; there is no in-memory query cache

2. **Record store**: `map["fqdn:TYPE"][]DNSRecord` guarded by a `sync.RWMutex`
   - `LoadConfig` reads the JSON config file at startup
   - `AddRecord` / `ReplaceRecord` validate changes before committing them; `GetRecords` returns a deep copy

3. **`BuildDNSResponse`**: turns stored records into DNS answers
   - A/AAAA values are validated as IPv4/IPv6 addresses
   - CNAME targets and MX hosts are normalized to FQDN (non-FQDN values would fail to pack)
   - TXT values longer than 255 bytes are split into several `<character-string>`s
   - Values that cannot be represented are skipped and logged

4. **`forwardToGoogleDNS`**: POSTs the original wire query to the `dnsApi` endpoint
   (name is historical; the endpoint is configurable)

5. **`APIHandler`**: `/api/records` CRUD endpoint on the optional, separate management listener

6. **`healthCheckHandler`**: `/health` service status

## Configuration

Startup flags include `-config`, `-port`, `-admin-address`, `-hijack`, `-api-token` and `-cors-origin` (see [Run](#run)). The config file is a JSON object:

```json
{
  "dnsApi": "https://dns.google/dns-query",
  "records": [
    {"name": "example.com", "type": "A", "ttl": 300, "values": ["192.168.1.1"]}
  ]
}
```

- `dnsApi` is optional; it defaults to Google DNS.
- Records support `A`, `AAAA`, `CNAME`, `TXT` and `MX`; an `MX` value is `"<preference> <host>"`.
- Matching uses name + type, without wildcards. If no direct record exists, queries can follow local CNAME records, including A/AAAA queries. Local targets are included in the answer; external targets return the CNAME chain for the client's resolver to follow. Chains are limited to 16 aliases; cycles or longer chains return SERVFAIL. Explicit CNAME queries return just the queried alias.
- Configuration and API writes share validation: supported types only, valid names and values, TTL at most 2147483647, at most 256 values per record and 10000 values in the store. Duplicate values and CNAME coexistence with other types are rejected. Configuration TTL 0 is preserved; the API continues to default TTL 0 to 300.
- Invalid or missing configuration prevents startup when hijacking is enabled. A failed reload preserves the last valid configuration. With `-hijack=false`, configuration loading is skipped and API records do not affect DNS responses.
- `/health` and `/healthz` report process health. `/readyz` reports whether initialization succeeded, including pure proxy mode; it does not probe the upstream resolver.

## Testing

Run the test suite:

```bash
go test -v
```

Test coverage:

- Health check endpoint and CORS headers
- DNS query extraction from GET/POST and error handling
- Config loading and record store (add/get/delete)
- DNS answer building for A/AAAA/CNAME/TXT/MX, including FQDN normalization and TXT chunking
- Hijacked vs. forwarded queries end to end, and `/api/records` CRUD

## Performance

- Lightweight HTTP server using Go's standard library
- Minimal overhead for query forwarding
- Connection pooling through HTTP client
- TTL-based HTTP Cache-Control headers; no in-memory query cache

## Security Considerations

1. **HTTPS**: Unmatched queries use the configured upstream DoH endpoint (Google by default); terminate client-facing TLS at a reverse proxy
2. **CORS**: Defaults to all origins; use `-cors-origin` to restrict browser access. CORS is not authentication
3. **Input Validation**: Validates DNS query format
4. **Error Handling**: Graceful error responses without exposing internals
5. **Management API**: Defaults to loopback; disable with `-admin-address ""` if unused. Non-loopback bindings require `-api-token`; use TLS for remote access

## Production Deployment

### Using systemd

Create `/etc/systemd/system/dnshijacker.service`:

```ini
[Unit]
Description=DNS over HTTP Proxy
After=network.target

[Service]
Type=simple
User=nobody
WorkingDirectory=/opt/dnshijacker
ExecStart=/opt/dnshijacker/dnshijacker
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl enable dnshijacker
sudo systemctl start dnshijacker
```

### Using Docker

The repository ships a multi-stage `Dockerfile` that builds the Go package and produces a `ca-certificates`-enabled runtime image:

```bash
docker build -t dnshijacker .
docker run --name dnshijacker -d -p 8080:8080 -v "$PWD/dns_config.json:/app/dns_config.json:ro" dnshijacker
```

The image does not bake in `dns_config.json`; mount your own file (as above) or pass `-config` through the entrypoint. Without a valid config the server refuses to start; use `-hijack=false` to explicitly run as a pure proxy.

The default admin address is the container's loopback interface. Publishing port 8081 alone cannot reach it; access it locally with `docker exec` (the Alpine runtime includes `wget`):

```bash
docker exec dnshijacker wget -qO- http://127.0.0.1:8081/api/records
```

To reach the API from the Docker host, explicitly bind it to `0.0.0.0:8081`, configure a token, and publish it only on host loopback:

```bash
docker run --name dnshijacker-admin -d -p 8080:8080 -p 127.0.0.1:8081:8081 -v "$PWD/dns_config.json:/app/dns_config.json:ro" dnshijacker -admin-address 0.0.0.0:8081 -api-token "$DNSHIJACKER_API_TOKEN"
curl -H "Authorization: Bearer $DNSHIJACKER_API_TOKEN" http://127.0.0.1:8081/api/records
```

For remote administration, put a TLS reverse proxy in front of the host's loopback management port and preserve the Authorization header. The nginx example below exposes DoH only.

### Reverse Proxy (nginx)

```nginx
server {
    listen 443 ssl http2;
    server_name doh.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location /dns-query {
        proxy_pass http://localhost:8080;
        proxy_set_header Content-Type "application/dns-message";
    }
}
```

## Limitations

1. No wildcard records; CNAME chains resolve local targets only. External targets return aliases without upstream expansion.
2. Records added through the API are kept in memory and lost on restart; `dns_config.json` is never rewritten
3. API bearer authentication is optional on loopback and mandatory for non-loopback bindings; there is no built-in TLS or role-based authorization
4. No query caching (relies on HTTP Cache-Control headers) and no rate limiting
5. Single instance only (no clustering support)
6. No EDNS(0)/DNSSEC handling: hijacked answers carry no OPT record and no SOA

## Future Enhancements

- [ ] Support for multiple DNS backends
- [ ] Built-in caching layer
- [ ] Rate limiting
- [ ] Query logging and analytics
- [ ] Custom certificate support
- [ ] Persist API changes back to the config file (or a datastore)
- [ ] Metrics export (Prometheus format)
- [ ] Load balancing support

## Troubleshooting

### Server won't start

Check whether either enabled listener's port is already in use (defaults: 8080 and 8081). A bind failure on either prevents both servers from serving:

```bash
lsof -i :8080
lsof -i :8081
```

### DNS queries failing

1. Check internet connectivity
2. Verify the upstream DoH endpoint (`dnsApi`, Google DNS by default) is accessible: `curl https://dns.google/dns-query`
3. Check server logs for error messages

### CORS errors in browser

The server is already configured with permissive CORS headers. Check browser console for specific errors.

## License

MIT

## References

- [RFC 8484 - DNS Queries over HTTPS (DoH)](https://tools.ietf.org/html/rfc8484)
- [Google Public DNS](https://dns.google/)
- [DoH Documentation](https://developers.google.com/speed/public-dns/docs/doh)
