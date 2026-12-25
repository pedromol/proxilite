package validator

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pedromol/proxilite/httpx"
	"github.com/pedromol/proxilite/tor"
	"golang.org/x/net/proxy"
)

// DefaultTestURL is a reliable lightweight HTTPS endpoint hosted on Cloudflare to test connectivity, TLS and CONNECT tunneling.
const DefaultTestURL = "https://cloudflare.com/cdn-cgi/trace"

// TestResult represents the validation result for a tested proxy.
type TestResult struct {
	Proxy      string        `json:"proxy"`
	Alive      bool          `json:"alive"`
	Latency    time.Duration `json:"latency"`
	LatencyMs  int64         `json:"latency_ms"`
	StatusCode int           `json:"status_code"`
	Error      string        `json:"error,omitempty"`
}

// Config configures the proxy validator.
type Config struct {
	TorProxyAddr string
	TorAuth      *proxy.Auth
	TorDialer    proxy.Dialer
	TestURL      string
	Timeout      time.Duration
}

// Tester tests proxies by routing connection attempts through the Tor network.
type Tester struct {
	cfg       Config
	torDialer proxy.Dialer
}

// NewTester initializes a new proxy tester chained over Tor.
func NewTester(cfg Config) (*Tester, error) {
	if cfg.TestURL == "" {
		cfg.TestURL = DefaultTestURL
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 4 * time.Second
	}

	var dialer proxy.Dialer
	if cfg.TorDialer != nil {
		dialer = cfg.TorDialer
	} else {
		if cfg.TorProxyAddr == "" {
			cfg.TorProxyAddr = tor.DefaultTorProxyAddr
		}

		cleanTorAddr := strings.TrimPrefix(cfg.TorProxyAddr, "socks5://")
		cleanTorAddr = strings.TrimPrefix(cleanTorAddr, "socks5h://")

		d, err := proxy.SOCKS5("tcp", cleanTorAddr, cfg.TorAuth, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("failed to create tor dialer: %w", err)
		}
		dialer = d
	}

	return &Tester{
		cfg:       cfg,
		torDialer: dialer,
	}, nil
}

// Test validates a proxy through Tor. Returns TestResult with status and latency.
func (t *Tester) Test(ctx context.Context, proxyStr string) *TestResult {
	proxyStr = strings.TrimSpace(proxyStr)
	result := &TestResult{Proxy: proxyStr}

	normalized := proxyStr
	if !strings.Contains(normalized, "://") {
		normalized = "http://" + normalized
	}

	parsed, err := url.Parse(normalized)
	if err != nil {
		result.Error = fmt.Sprintf("invalid proxy URL: %v", err)
		return result
	}

	transport, err := t.buildChainedTransport(parsed)
	if err != nil {
		result.Error = fmt.Sprintf("transport setup failed: %v", err)
		return result
	}

	client := &http.Client{
		Transport: &tor.RoundTripper{
			Base:        transport,
			UAGenerator: httpx.RandomUA,
		},
		Timeout: t.cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	testCtx, cancel := context.WithTimeout(ctx, t.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(testCtx, http.MethodGet, t.cfg.TestURL, nil)
	if err != nil {
		result.Error = fmt.Sprintf("request creation failed: %v", err)
		return result
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)

	result.Latency = latency
	result.LatencyMs = latency.Milliseconds()

	if err != nil {
		result.Alive = false
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	// HTTP 200-399 is considered a successful proxy response
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		// Valida se o endpoint retornou a assinatura esperada
		if strings.Contains(t.cfg.TestURL, "cloudflare.com/cdn-cgi/trace") {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
			if !strings.Contains(string(bodyBytes), "visit_scheme=https") && !strings.Contains(string(bodyBytes), "h=cloudflare.com") {
				result.Alive = false
				result.Error = fmt.Sprintf("resposta inválida / captive portal (corpo: %q)", strings.TrimSpace(string(bodyBytes)))
				return result
			}
		} else if strings.Contains(t.cfg.TestURL, "detectportal.firefox.com") {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			if !strings.HasPrefix(strings.TrimSpace(string(bodyBytes)), "success") {
				result.Alive = false
				result.Error = fmt.Sprintf("captive portal / resposta falsa detectada (corpo: %q)", strings.TrimSpace(string(bodyBytes)))
				return result
			}
		}
		result.Alive = true
	} else {
		result.Alive = false
		result.Error = fmt.Sprintf("HTTP status %d", resp.StatusCode)
	}

	return result
}

func (t *Tester) buildChainedTransport(proxyURL *url.URL) (*http.Transport, error) {
	scheme := strings.ToLower(proxyURL.Scheme)

	switch scheme {
	case "http", "https":
		return &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := t.torDialer.(proxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, addr)
				}
				return t.torDialer.Dial(network, addr)
			},
			DisableKeepAlives:      true,
			ResponseHeaderTimeout: t.cfg.Timeout,
			TLSHandshakeTimeout:    t.cfg.Timeout,
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
		}, nil

	case "socks5", "socks5h":
		var auth *proxy.Auth
		if proxyURL.User != nil {
			pwd, _ := proxyURL.User.Password()
			auth = &proxy.Auth{
				User:     proxyURL.User.Username(),
				Password: pwd,
			}
		}

		socksDialer, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, t.torDialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 dialer creation failed: %w", err)
		}

		return &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := socksDialer.(proxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, addr)
				}
				return socksDialer.Dial(network, addr)
			},
			DisableKeepAlives:      true,
			ResponseHeaderTimeout: t.cfg.Timeout,
			TLSHandshakeTimeout:    t.cfg.Timeout,
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
		}, nil

	case "socks4", "socks4a":
		return &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialSOCKS4ThroughTor(ctx, t.torDialer, proxyURL.Host, addr)
			},
			DisableKeepAlives:      true,
			ResponseHeaderTimeout: t.cfg.Timeout,
			TLSHandshakeTimeout:    t.cfg.Timeout,
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported proxy protocol: %s", scheme)
	}
}

func dialSOCKS4ThroughTor(ctx context.Context, torDialer proxy.Dialer, socks4Host, targetAddr string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if cd, ok := torDialer.(proxy.ContextDialer); ok {
		conn, err = cd.DialContext(ctx, "tcp", socks4Host)
	} else {
		conn, err = torDialer.Dial("tcp", socks4Host)
	}
	if err != nil {
		return nil, fmt.Errorf("failed connecting to socks4 proxy via tor: %w", err)
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		return nil, err
	}

	var req []byte
	ip := net.ParseIP(host).To4()
	if ip != nil {
		req = make([]byte, 9)
		req[0] = 0x04
		req[1] = 0x01
		binary.BigEndian.PutUint16(req[2:4], uint16(portNum))
		copy(req[4:8], ip)
		req[8] = 0x00
	} else {
		// SOCKS4a with remote DNS resolution
		req = make([]byte, 9+len(host)+1)
		req[0] = 0x04
		req[1] = 0x01
		binary.BigEndian.PutUint16(req[2:4], uint16(portNum))
		req[4], req[5], req[6], req[7] = 0, 0, 0, 1
		req[8] = 0x00
		copy(req[9:], []byte(host))
		req[9+len(host)] = 0x00
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks4 handshake write failed: %w", err)
	}

	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks4 handshake read failed: %w", err)
	}

	if resp[1] != 0x5A {
		conn.Close()
		return nil, fmt.Errorf("socks4 request rejected with code 0x%02x", resp[1])
	}

	return conn, nil
}
