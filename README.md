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
- **Production Ready**: Includes proper error handling and logging

## Build

```bash
go build -o dnshijacker
```

## Run

```bash
./dnshijacker                                   # hijacking on, reads dns_config.json
./dnshijacker -config /path/to/config.json -port :9999
./dnshijacker -hijack=false                     # pure proxy; /api/records stays available
./dnshijacker -api-token "$DNSHIJACKER_API_TOKEN" -cors-origin https://admin.example.com
```

The server will start on `http://localhost:8080` by default.

| Flag | Default | Description |
|---|---|---|
| `-config` | `dns_config.json` | Path to the DNS record configuration file |
| `-port` | `:8080` | Listen address |
| `-hijack` | `true` | Load records from the config file; set `false` to run as a pure proxy |
| `-api-token` | empty | Require `Authorization: Bearer <token>` for `/api/records`; set this in exposed deployments |
| `-cors-origin` | `*` | Allowed CORS origin for DNS and records endpoints; restrict this in exposed deployments |

## API Endpoints

### DNS Query Endpoint

**Endpoint**: `/dns-query`

#### POST Request (Recommended)

Send a DNS message (wire format) in the request body:

```bash
curl -X POST \
  --data-binary @query.bin \
  -H "Content-Type: application/dns-message" \
  http://localhost:8080/dns-query \
  --output response.bin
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

**Endpoint**: `/api/records` (always registered, independent of `-hijack`)

Supports `GET` (list/query), `POST` (append), `PUT` (replace) and `DELETE`.
See [API_DOCS.md](API_DOCS.md) for the full reference.

```bash
curl http://localhost:8080/api/records
curl -X POST http://localhost:8080/api/records -d '{"name":"dev.example.com","type":"A","values":["127.0.0.1"]}'
```

Changes made through the API live in memory only: restarting the process drops them and re-loads `dns_config.json`.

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
   - Serializes the response with `Cache-Control: max-age=300`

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

5. **`APIHandler`**: `/api/records` CRUD endpoint

6. **`healthCheckHandler`**: `/health` service status

## Configuration

Three flags control startup: `-config`, `-port` and `-hijack` (see [Run](#run)). The config file is a JSON object:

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
- Response caching support with Cache-Control headers

## Security Considerations

1. **HTTPS**: All queries are forwarded to Google's DNS over HTTPS
2. **CORS**: Currently allows all origins - consider restricting in production
3. **Input Validation**: Validates DNS query format
4. **Error Handling**: Graceful error responses without exposing internals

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

The repository ships a multi-stage `Dockerfile` that builds `main.go` + `hijack.go` and produces a `ca-certificates`-enabled runtime image:

```bash
docker build -t dnshijacker .
docker run -p 8080:8080 -v "$PWD/dns_config.json:/app/dns_config.json:ro" dnshijacker
```

The image does not bake in `dns_config.json`; mount your own file (as above) or pass `-config` through the entrypoint. Without a valid config the server refuses to start; use `-hijack=false` to explicitly run as a pure proxy.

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
3. `/api/records` has no authentication and CORS allows every origin — put it behind a reverse proxy with auth before exposing it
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

Check if port 8080 is already in use:

```bash
lsof -i :8080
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
