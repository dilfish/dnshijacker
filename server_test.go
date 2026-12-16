package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestManagementListenerIsolation(t *testing.T) {
	dh := newTestHijacker()
	for _, tc := range []struct {
		name    string
		handler http.Handler
		path    string
		want    int
	}{
		{"public API", dnsMux(dh), "/api/records", http.StatusNotFound},
		{"public health", dnsMux(dh), "/healthz", http.StatusOK},
		{"admin API", adminMux(dh), "/api/records", http.StatusOK},
		{"admin DNS", adminMux(dh), "/dns-query", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
			if w.Code != tc.want {
				t.Fatalf("HTTP %d, want %d", w.Code, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		address              string
		authenticated, valid bool
	}{
		{"", false, true}, {defaultAdminAddr, false, true}, {"[::1]:8081", false, true},
		{"localhost:8081", false, true}, {":8081", false, false}, {"0.0.0.0:8081", false, false},
		{"[::]:8081", false, false}, {"192.0.2.1:8081", false, false},
		{":8081", true, true}, {"invalid", true, false},
	} {
		token := ""
		if tc.authenticated {
			token = "test-only"
		}
		if err := validateAdminAddress(tc.address, token); (err == nil) != tc.valid {
			t.Fatalf("unexpected address validation: %s", tc.address)
		}
	}
}

func TestBothServersDrainOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deadline, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	started := make(chan net.Addr, 2)
	entered := make(chan struct{}, 2)
	shutdown := make(chan struct{}, 2)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	servers := make([]*http.Server, 2)
	for i := range servers {
		servers[i] = newHTTPServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release
			w.WriteHeader(http.StatusNoContent)
		}))
		servers[i].BaseContext = func(l net.Listener) context.Context { started <- l.Addr(); return context.Background() }
		servers[i].RegisterOnShutdown(func() { shutdown <- struct{}{} })
	}
	done := make(chan error, 1)
	go func() { done <- serveServers(ctx, servers) }()
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	responses := make(chan error, 2)
	for range servers {
		var addr net.Addr
		select {
		case addr = <-started:
		case <-deadline.Done():
			t.Fatal("servers did not start")
		}
		go func() {
			r, err := client.Get("http://" + addr.String())
			if err == nil {
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != http.StatusNoContent {
					t.Errorf("HTTP %d", r.StatusCode)
				}
			}
			responses <- err
		}()
	}
	for range servers {
		select {
		case <-entered:
		case <-deadline.Done():
			t.Fatal("requests did not start")
		}
	}
	cancel()
	for range servers {
		select {
		case <-shutdown:
		case <-deadline.Done():
			t.Fatal("servers did not shut down")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("shutdown abandoned active requests: %v", err)
	default:
	}
	close(release)
	for range servers {
		select {
		case err := <-responses:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline.Done():
			t.Fatal("requests did not drain")
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline.Done():
		t.Fatal("shutdown did not finish")
	}
}

func TestBindFailureClosesEarlierListener(t *testing.T) {
	first := newHTTPServer("127.0.0.1:0", dnsMux(newTestHijacker()))
	// The second address is intentionally invalid; no server may start serving.
	first.BaseContext = func(net.Listener) context.Context { t.Error("started partial service"); return context.Background() }
	err := serveServers(context.Background(), []*http.Server{first, newHTTPServer("invalid address", http.NotFoundHandler())})
	if err == nil {
		t.Fatal("accepted invalid listener")
	}
}
