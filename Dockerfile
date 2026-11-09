FROM golang:1.25.3-alpine AS builder

WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies before copying sources so the layer is cached
RUN go mod download

# Copy source code (every .go file that makes up the main package)
COPY main.go hijack.go ./

# Build the application
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dnshijacker .

# Final stage
FROM alpine:latest

# Install ca-certificates for HTTPS
RUN apk --no-cache add ca-certificates

WORKDIR /app

COPY --from=builder /app/dnshijacker /usr/local/bin/dnshijacker

EXPOSE 8080

ENTRYPOINT ["dnshijacker"]
