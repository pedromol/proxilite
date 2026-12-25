package validator

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type directDialer struct {
	d net.Dialer
}

func (d *directDialer) Dial(network, addr string) (net.Conn, error) {
	return d.d.Dial(network, addr)
}

func (d *directDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.d.DialContext(ctx, network, addr)
}

func TestTester_DirectMock(t *testing.T) {
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	}))
	defer targetServer.Close()

	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("proxied success"))
	}))
	defer proxyServer.Close()

	tester := &Tester{
		cfg: Config{
			TestURL: targetServer.URL,
			Timeout: 2 * time.Second,
		},
		torDialer: &directDialer{},
	}

	result := tester.Test(context.Background(), proxyServer.URL)
	if !result.Alive {
		t.Errorf("expected proxy to be alive, got error: %s", result.Error)
	}
	if result.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", result.StatusCode)
	}
}

func TestTester_DeadProxy(t *testing.T) {
	tester := &Tester{
		cfg: Config{
			TestURL: "http://example.com",
			Timeout: 500 * time.Millisecond,
		},
		torDialer: &directDialer{},
	}

	result := tester.Test(context.Background(), "http://127.0.0.1:59999")
	if result.Alive {
		t.Errorf("expected dead proxy to fail, got alive=true")
	}
}

func TestTester_UnsupportedScheme(t *testing.T) {
	tester := &Tester{
		cfg: Config{
			TestURL: "http://example.com",
			Timeout: 1 * time.Second,
		},
		torDialer: &directDialer{},
	}

	result := tester.Test(context.Background(), "ftp://127.0.0.1:21")
	if result.Alive {
		t.Errorf("expected unsupported scheme to fail")
	}
}

type trackingDialer struct {
	mu          sync.Mutex
	dialedAddrs []string
}

func (td *trackingDialer) Dial(network, addr string) (net.Conn, error) {
	td.mu.Lock()
	td.dialedAddrs = append(td.dialedAddrs, addr)
	td.mu.Unlock()
	return (&net.Dialer{}).Dial(network, addr)
}

func (td *trackingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	td.mu.Lock()
	td.dialedAddrs = append(td.dialedAddrs, addr)
	td.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func TestTester_StrictTorChainingVerification(t *testing.T) {
	tracker := &trackingDialer{}
	tester := &Tester{
		cfg: Config{
			TestURL: "http://example.com/test",
			Timeout: 500 * time.Millisecond,
		},
		torDialer: tracker,
	}

	// 1. HTTP Proxy: must dial the HTTP proxy's host:port through torDialer
	_ = tester.Test(context.Background(), "http://198.51.100.10:8080")

	// 2. SOCKS5 Proxy: must dial the SOCKS5 proxy's host:port through torDialer
	_ = tester.Test(context.Background(), "socks5://198.51.100.20:1080")

	// 3. SOCKS4 Proxy: must dial the SOCKS4 proxy's host:port through torDialer
	_ = tester.Test(context.Background(), "socks4://198.51.100.30:1080")

	tracker.mu.Lock()
	addrs := tracker.dialedAddrs
	tracker.mu.Unlock()

	hasHTTP := false
	hasSOCKS5 := false
	hasSOCKS4 := false

	for _, addr := range addrs {
		if strings.Contains(addr, "198.51.100.10:8080") {
			hasHTTP = true
		}
		if strings.Contains(addr, "198.51.100.20:1080") {
			hasSOCKS5 = true
		}
		if strings.Contains(addr, "198.51.100.30:1080") {
			hasSOCKS4 = true
		}
	}

	if !hasHTTP {
		t.Errorf("expected tor dialer to be used for HTTP proxy, got: %v", addrs)
	}
	if !hasSOCKS5 {
		t.Errorf("expected tor dialer to be used for SOCKS5 proxy, got: %v", addrs)
	}
	if !hasSOCKS4 {
		t.Errorf("expected tor dialer to be used for SOCKS4 proxy, got: %v", addrs)
	}
}

func TestTester_TorOfflineBlocksValidation(t *testing.T) {
	// If Tor daemon address points to a dead local port, tester initialization fails or dials fail
	tester, err := NewTester(Config{
		TorProxyAddr: "127.0.0.1:59998", // port where Tor is NOT running
		TestURL:      "http://example.com",
		Timeout:      500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create tester: %v", err)
	}

	// Try validating any proxy: it MUST fail because Tor is offline and cannot be bypassed
	res := tester.Test(context.Background(), "http://1.1.1.1:8080")
	if res.Alive {
		t.Errorf("expected validation to fail when Tor is offline, but reported alive=true")
	}
	if !strings.Contains(res.Error, "connection refused") && !strings.Contains(res.Error, "connect") {
		t.Logf("connection error as expected: %s", res.Error)
	}
}
