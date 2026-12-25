package tor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pedromol/proxilite/httpx"
	"golang.org/x/net/proxy"
)

// DefaultTorProxyAddr is the default SOCKS5 address for a local Tor daemon.
const DefaultTorProxyAddr = "127.0.0.1:9050"

// TorCheckURL is the official Tor check endpoint.
const TorCheckURL = "https://check.torproject.org/api/ip"

// RoundTripper wraps an http.RoundTripper to ensure each outgoing request
// carries a User-Agent provided by httpx (and optional common headers).
type RoundTripper struct {
	Base               http.RoundTripper
	UAGenerator        func() string
	ApplyCommonHeaders bool
}

// RoundTrip executes a single HTTP transaction and injects httpx headers.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())

	if rt.ApplyCommonHeaders {
		httpx.CommonHeaders(cloned)
	} else {
		ua := ""
		if rt.UAGenerator != nil {
			ua = rt.UAGenerator()
		} else {
			ua = httpx.RandomUA()
		}
		cloned.Header.Set("User-Agent", ua)
	}

	base := rt.Base
	if base == nil {
		base = http.DefaultTransport
	}

	return base.RoundTrip(cloned)
}

// NewTransport creates an http.Transport configured to route all traffic
// through the specified SOCKS5 Tor proxy.
func NewTransport(proxyAddr string) (*http.Transport, error) {
	return NewTransportWithAuth(proxyAddr, nil)
}

// NewTransportWithAuth creates an http.Transport configured with optional SOCKS5
// credentials. Tor uses distinct SOCKS credentials to isolate circuits (IsolateSOCKSAuth),
// effectively rotating exit nodes per session.
func NewTransportWithAuth(proxyAddr string, auth *proxy.Auth) (*http.Transport, error) {
	if proxyAddr == "" {
		proxyAddr = DefaultTorProxyAddr
	}

	cleanAddr := strings.TrimPrefix(proxyAddr, "socks5://")
	cleanAddr = strings.TrimPrefix(cleanAddr, "socks5h://")

	dialer, err := proxy.SOCKS5("tcp", cleanAddr, auth, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("failed to create SOCKS5 dialer for %s: %w", cleanAddr, err)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return dialer.Dial(network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return transport, nil
}
