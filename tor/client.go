package tor

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pedromol/proxilite/httpx"
	"github.com/pedromol/torogo"
	"golang.org/x/net/proxy"
)

// CheckResult represents the payload returned by the Tor verification endpoint.
type CheckResult struct {
	IsTor bool   `json:"IsTor"`
	IP    string `json:"IP"`
}

// Option allows customizing the Tor Client.
type Option func(*Client)

// WithProxyAddr sets an optional external Tor SOCKS5 proxy address (e.g. "127.0.0.1:9050").
// If empty, the embedded pure-Go torogo engine is used by default.
func WithProxyAddr(addr string) Option {
	return func(c *Client) {
		c.proxyAddr = addr
	}
}

// WithControlAddr sets the Tor Control Port address (e.g. "127.0.0.1:9051").
func WithControlAddr(addr string) Option {
	return func(c *Client) {
		c.controlAddr = addr
	}
}

// WithTimeout sets the HTTP client timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		c.timeout = d
	}
}

// WithUAGenerator customizes the function generating the User-Agent.
func WithUAGenerator(fn func() string) Option {
	return func(c *Client) {
		c.uaGenerator = fn
	}
}

// WithCommonHeaders toggles applying httpx.CommonHeaders to all requests.
func WithCommonHeaders(apply bool) Option {
	return func(c *Client) {
		c.applyCommonHeaders = apply
	}
}

// WithCustomTransport overrides the underlying transport.
func WithCustomTransport(transport http.RoundTripper) Option {
	return func(c *Client) {
		c.customTransport = transport
	}
}

// Client is an HTTP client that routes traffic through Tor (using embedded torogo by default,
// or an optional external SOCKS5 daemon) and injects headers/User-Agent from httpx.
type Client struct {
	mu                 sync.RWMutex
	proxyAddr          string
	controlAddr        string
	timeout            time.Duration
	uaGenerator        func() string
	applyCommonHeaders bool
	customTransport    http.RoundTripper

	torogoClient *torogo.Client
	torDialer    proxy.Dialer

	currentSession string
	lastExitIP     string
	bannedExits    map[string]time.Time
	httpClient     *http.Client
}

// NewClient initializes a new Tor-backed HTTP client.
func NewClient(opts ...Option) (*Client, error) {
	c := &Client{
		timeout:     30 * time.Second,
		uaGenerator: httpx.RandomUA,
		bannedExits: make(map[string]time.Time),
	}

	for _, opt := range opts {
		opt(c)
	}

	if err := c.initClient(); err != nil {
		return nil, err
	}

	return c, nil
}

func (c *Client) initClient() error {
	var baseTransport http.RoundTripper

	if c.customTransport != nil {
		baseTransport = c.customTransport
	} else if c.proxyAddr != "" && c.proxyAddr != DefaultTorProxyAddr {
		// External SOCKS5 Tor proxy explicitly requested
		var auth *proxy.Auth
		if c.currentSession != "" {
			auth = &proxy.Auth{
				User:     c.currentSession,
				Password: "proxilite_pwd",
			}
		}

		tr, err := NewTransportWithAuth(c.proxyAddr, auth)
		if err != nil {
			return fmt.Errorf("failed to initialize external tor transport: %w", err)
		}
		baseTransport = tr

		cleanAddr := strings.TrimPrefix(c.proxyAddr, "socks5://")
		cleanAddr = strings.TrimPrefix(cleanAddr, "socks5h://")
		if d, err := proxy.SOCKS5("tcp", cleanAddr, auth, proxy.Direct); err == nil {
			c.torDialer = d
		}
	} else {
		// Embedded pure-Go Tor engine (torogo)
		tg, err := torogo.NewClient(
			context.Background(),
			torogo.WithLazyBootstrap(),
			torogo.WithDisableGuards(),
			torogo.WithCircuitTimeout(15*time.Second),
		)
		if err != nil {
			return fmt.Errorf("failed to initialize embedded torogo client: %w", err)
		}
		c.torogoClient = tg
		c.torDialer = tg
		baseTransport = tg.Transport()
	}

	rt := &RoundTripper{
		Base:               baseTransport,
		UAGenerator:        c.uaGenerator,
		ApplyCommonHeaders: c.applyCommonHeaders,
	}

	c.httpClient = &http.Client{
		Transport: rt,
		Timeout:   c.timeout,
	}

	return nil
}

// NewIsolatedClient retorna um *http.Client respaldado pelo Tor com conexões keep-alive desabilitadas,
// garantindo que cada requisição monte um circuito de 3 hops exclusivo no torogo com nós de saída distintos.
func (c *Client) NewIsolatedClient() *http.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var baseTr http.RoundTripper
	if c.customTransport != nil {
		baseTr = c.customTransport
	} else if c.torogoClient != nil {
		baseTr = &http.Transport{
			DialContext:       c.torogoClient.DialContext,
			DisableKeepAlives: true,
		}
	} else if c.proxyAddr != "" {
		cleanAddr := strings.TrimPrefix(c.proxyAddr, "socks5://")
		cleanAddr = strings.TrimPrefix(cleanAddr, "socks5h://")
		d, err := proxy.SOCKS5("tcp", cleanAddr, nil, proxy.Direct)
		if err == nil {
			baseTr = &http.Transport{
				Dial:              d.Dial,
				DisableKeepAlives: true,
			}
		}
	}

	if baseTr == nil {
		return c.httpClient
	}

	return &http.Client{
		Transport: &RoundTripper{
			Base:               baseTr,
			UAGenerator:        c.uaGenerator,
			ApplyCommonHeaders: c.applyCommonHeaders,
		},
		Timeout: c.timeout,
	}
}

// Dialer returns the underlying proxy.Dialer (pure-Go torogo or external SOCKS5 dialer).
func (c *Client) Dialer() proxy.Dialer {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.torDialer != nil {
		return c.torDialer
	}
	if c.torogoClient != nil {
		return c.torogoClient
	}
	return proxy.Direct
}

// ProxyAddr returns the configured SOCKS5 proxy address (if any).
func (c *Client) ProxyAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.proxyAddr != "" {
		return c.proxyAddr
	}
	if c.torogoClient != nil {
		return "torogo://embedded"
	}
	return ""
}

// CurrentSession returns the current SOCKS isolation session identifier.
func (c *Client) CurrentSession() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentSession
}

// LastExitIP returns the most recently verified Tor exit IP.
func (c *Client) LastExitIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastExitIP
}

// HTTPClient returns the underlying *http.Client.
func (c *Client) HTTPClient() *http.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.httpClient
}

// Do executes an HTTP request through Tor with httpx headers.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	c.mu.RLock()
	client := c.httpClient
	c.mu.RUnlock()
	return client.Do(req)
}

// Get executes a GET request through Tor.
func (c *Client) Get(ctx context.Context, targetURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create GET request: %w", err)
	}
	return c.Do(req)
}

// Check verifies the connection to the Tor network by requesting
// the Tor project check endpoint.
func (c *Client) Check(ctx context.Context) (*CheckResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, TorCheckURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create check request: %w", err)
	}

	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tor connection check failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("tor check returned status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var res CheckResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("failed to parse tor check response (%s): %w", string(body), err)
	}

	c.mu.Lock()
	c.lastExitIP = res.IP
	c.mu.Unlock()

	return &res, nil
}

// BanExitIP adiciona um IP de saída à lista temporária de nós em rate-limit/bloqueados.
func (c *Client) BanExitIP(ip string, ttl time.Duration) {
	if ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bannedExits == nil {
		c.bannedExits = make(map[string]time.Time)
	}
	c.bannedExits[ip] = time.Now().Add(ttl)
}

func (c *Client) isExitBannedLocked(ip string) bool {
	if c.bannedExits == nil || ip == "" {
		return false
	}
	expiry, exists := c.bannedExits[ip]
	if !exists {
		return false
	}
	if time.Now().After(expiry) {
		delete(c.bannedExits, ip)
		return false
	}
	return true
}

// CloseIdleConnections fecha as conexões TCP ociosas do pool HTTP para forçar a abertura de novos circuitos.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient != nil {
		if tr, ok := c.httpClient.Transport.(*RoundTripper); ok {
			if httpTr, ok := tr.Base.(*http.Transport); ok {
				httpTr.CloseIdleConnections()
			}
		}
	}
}

// Reconnect força a rotação do circuito Tor e garante a obtenção de um IP de saída diferente do anterior e livre de rate-limit.
func (c *Client) Reconnect(ctx context.Context) (*CheckResult, error) {
	c.mu.RLock()
	prevIP := c.lastExitIP
	c.mu.RUnlock()

	maxRetries := 5
	var lastRes *CheckResult
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		c.CloseIdleConnections()

		c.mu.RLock()
		isTorogo := c.torogoClient != nil || c.customTransport != nil
		c.mu.RUnlock()

		var res *CheckResult
		var err error

		if isTorogo {
			res, err = c.Check(ctx)
		} else {
			res, err = c.reconnectExternal(ctx)
		}

		if err != nil {
			lastErr = err
			time.Sleep(300 * time.Millisecond)
			continue
		}

		lastRes = res

		c.mu.Lock()
		isBanned := c.isExitBannedLocked(res.IP)
		isSame := prevIP != "" && res.IP == prevIP
		if !isBanned && !isSame {
			c.lastExitIP = res.IP
			c.mu.Unlock()
			return res, nil
		}
		c.mu.Unlock()

		// Se o IP é repetido ou está na lista de banidos por rate-limit, descarta conexões e tenta outro circuito
		c.CloseIdleConnections()
		time.Sleep(300 * time.Millisecond)
	}

	if lastRes != nil {
		c.mu.Lock()
		c.lastExitIP = lastRes.IP
		c.mu.Unlock()
		return lastRes, nil
	}

	return nil, fmt.Errorf("falha ao rotacionar para novo exit IP Tor: %w", lastErr)
}

func (c *Client) reconnectExternal(ctx context.Context) (*CheckResult, error) {
	randomBytes := make([]byte, 8)
	rand.Read(randomBytes)
	newSession := fmt.Sprintf("session_%d_%s", time.Now().UnixNano(), hex.EncodeToString(randomBytes))

	c.mu.Lock()
	c.currentSession = newSession
	if c.httpClient != nil {
		if tr, ok := c.httpClient.Transport.(*RoundTripper); ok {
			if httpTr, ok := tr.Base.(*http.Transport); ok {
				httpTr.CloseIdleConnections()
			}
		}
	}

	if err := c.initClient(); err != nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("failed to re-initialize client during tor reconnect: %w", err)
	}

	controlAddr := c.controlAddr
	proxyAddr := c.proxyAddr
	c.mu.Unlock()

	if controlAddr != "" {
		_ = sendControlSignalNewnym(controlAddr)
	} else if proxyAddr != "" {
		_ = sendControlSignalNewnym("127.0.0.1:9051")
	}

	return c.Check(ctx)
}

// RotateCircuit is an alias for Reconnect.
func (c *Client) RotateCircuit(ctx context.Context) (*CheckResult, error) {
	return c.Reconnect(ctx)
}

// Close closes the underlying client resources.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.torogoClient != nil {
		return c.torogoClient.Close()
	}
	return nil
}

func sendControlSignalNewnym(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "AUTHENTICATE \"\"\r\n")
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "250") {
		return fmt.Errorf("control auth failed: %s", line)
	}

	fmt.Fprintf(conn, "SIGNAL NEWNYM\r\n")
	line, err = reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "250") {
		return fmt.Errorf("signal newnym failed: %s", line)
	}

	return nil
}
