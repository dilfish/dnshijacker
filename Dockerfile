FROM golang:1.25.3-alpine as builder

WORKDIR /app

# Copy go mod files
COPY go.mod go.mod

# Copy source code
COPY main.go main.go

# Build the application
RUN go build -o dnshijacker

# Final stage
FROM alpine:latest

# Install ca-certificates for HTTPS
RUN apk --no-cache add ca-certificates

COPY --from=builder /app/dnshijacker /usr/local/bin/dnshijacker

EXPOSE 8080

ENTRYPOINT ["dnshijacker"]
