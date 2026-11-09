# DNS over HTTP Proxy

A DNS over HTTP (DoH) proxy implementation in Go that forwards DNS queries to Google's DNS API (`https://dns.google/dns-query`).

## Features

- **RFC 8484 Compliant**: Implements DNS over HTTPS as specified in RFC 8484
- **Dual Protocol Support**: 
  - GET requests with base64url-encoded DNS queries
  - POST requests with DNS messages in the request body
- **CORS Enabled**: Allows cross-origin requests for browser-based DNS clients
- **Google DNS Integration**: Forwards all queries to Google's public DNS service
- **Health Check Endpoint**: Built-in `/health` endpoint for monitoring
- **Production Ready**: Includes proper error handling and logging

## Build

```bash
go build -o dnshijacker
```

## Run

```bash
./dnshijacker
```

The server will start on `http://localhost:8080`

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

1. **dnsQueryHandler**: Main handler for DNS queries
   - Supports GET and POST methods
   - Validates and extracts DNS queries
   - Forwards to Google DNS API
   - Returns responses with proper headers

2. **extractDNSQueryFromGET**: Extracts DNS query from GET request
   - Handles base64url decoding
   - Manages padding for base64url format

3. **forwardToGoogleDNS**: Forwards query to Google DNS API
   - Handles HTTPS communication
   - Manages error handling
   - Preserves DNS message format

4. **healthCheckHandler**: Provides service health status

## Configuration

The server uses hardcoded configuration which can be modified:

- **Port**: Change `defaultPort` in `main.go`
- **DNS API**: Change `googleDNSAPI` in `main.go`
- **CORS Origin**: Modify CORS headers in `dnsQueryHandler`

## Testing

Run the test suite:

```bash
go test -v
```

Test coverage:

- Health check endpoint
- CORS headers validation
- DNS query extraction from GET/POST
- Error handling for invalid requests
- Empty request body handling
- Invalid HTTP methods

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

The image does not bake in `dns_config.json`; mount your own file (as above) or pass `-config` through the entrypoint. Without a config the server logs a warning and forwards every query upstream.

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

1. Currently uses a fixed connection to Google DNS API
2. No query caching (relies on HTTP Cache-Control headers)
3. No rate limiting
4. Single instance only (no clustering support)

## Future Enhancements

- [ ] Support for multiple DNS backends
- [ ] Built-in caching layer
- [ ] Rate limiting
- [ ] Query logging and analytics
- [ ] Custom certificate support
- [ ] Configuration file support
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
2. Verify Google DNS API is accessible: `curl https://dns.google/dns-query`
3. Check server logs for error messages

### CORS errors in browser

The server is already configured with permissive CORS headers. Check browser console for specific errors.

## License

MIT

## References

- [RFC 8484 - DNS Queries over HTTPS (DoH)](https://tools.ietf.org/html/rfc8484)
- [Google Public DNS](https://dns.google/)
- [DoH Documentation](https://developers.google.com/speed/public-dns/docs/doh)
