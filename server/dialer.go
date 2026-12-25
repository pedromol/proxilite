package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pedromol/proxilite"
	"github.com/pedromol/proxilite/tor"
	"golang.org/x/net/proxy"
)

// Mode controla a estratégia de saída do RotatingDialer.
type Mode string

const (
	// ModePool usa proxies do pool com failover e cai no Tor se o pool estiver vazio/esgotado.
	ModePool Mode = "pool"
	// ModeTor roteia todo o tráfego diretamente via Tor (torogo).
	ModeTor Mode = "tor"
	// ModeHybrid inclui o Tor diretamente na rotação junto com os proxies do pool.
	ModeHybrid Mode = "hybrid"
)

// DefaultCooldown é o tempo padrão de cooldown temporário aplicado a um proxy após falha.
const DefaultCooldown = 2 * time.Minute

// ParseMode normaliza o modo de operação informado por flag/env.
func ParseMode(raw string) Mode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tor":
		return ModeTor
	case "hybrid":
		return ModeHybrid
	default:
		return ModePool
	}
}

type routeEntry struct {
	route         proxilite.Route
	dead          bool
	cooldownUntil time.Time
}

func (e routeEntry) isUnavailable(now time.Time) bool {
	if e.dead {
		return true
	}
	return !e.cooldownUntil.IsZero() && now.Before(e.cooldownUntil)
}

// Stats resume o estado atual do pool e contadores de tráfego do RotatingDialer.
type Stats struct {
	Mode        Mode   `json:"mode"`
	Total       int    `json:"total"`
	Alive       int    `json:"alive"`
	Dead        int    `json:"dead"`
	Cooling     int    `json:"cooling"`
	TorEnabled  bool   `json:"tor_enabled"`
	ChainViaTor bool   `json:"chain_via_tor"`
	ActiveProxy string `json:"active_proxy,omitempty"`
	Requests    uint64 `json:"requests"`
	OK          uint64 `json:"ok"`
	Errors      uint64 `json:"errors"`
	Retries     uint64 `json:"retries"`
	LastSync    int64  `json:"last_sync,omitempty"`
}

// RouteFetcher busca a lista atualizada de rotas de um backend externo (ex: Postgres/Redis).
type RouteFetcher func(ctx context.Context) ([]proxilite.Route, error)

// RotatingDialer disca conexões TCP de saída usando proxies do pool e/ou Tor (torogo),
// com failover automático, cooldown temporário, suporte a HTTP/HTTPS/SOCKS4/4a/SOCKS5
// e encadeamento opcional Tor -> Proxy.
type RotatingDialer struct {
	mu          sync.RWMutex
	mode        Mode
	entries     []routeEntry
	seen        map[string]bool
	active      int
	dialTimeout time.Duration
	cooldown    time.Duration
	chainViaTor bool
	torClient   *tor.Client
	torDialer   proxy.Dialer
	requests    atomic.Uint64
	reqOK       atomic.Uint64
	reqErr      atomic.Uint64
	reqRetries  atomic.Uint64
	lastSync    atomic.Int64
	nowFunc     func() time.Time
}

// NewRotatingDialer cria um dialer rotativo com o modo e timeout configurados.
func NewRotatingDialer(mode Mode, torClient *tor.Client, dialTimeout time.Duration) *RotatingDialer {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	d := &RotatingDialer{
		mode:        mode,
		seen:        make(map[string]bool),
		dialTimeout: dialTimeout,
		cooldown:    DefaultCooldown,
		torClient:   torClient,
	}
	if torClient != nil {
		d.torDialer = torClient.Dialer()
	}
	return d
}

func (d *RotatingDialer) now() time.Time {
	if d.nowFunc != nil {
		return d.nowFunc()
	}
	return time.Now()
}

// SetTorDialer permite injetar um proxy.Dialer customizado para o caminho Tor (útil em testes).
func (d *RotatingDialer) SetTorDialer(td proxy.Dialer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.torDialer = td
}

// SetCooldown configura a duração do cooldown temporário aplicado após falha de um proxy.
// Se <= 0, falhas marcam o proxy como permanentemente morto na memória.
func (d *RotatingDialer) SetCooldown(cd time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cooldown = cd
}

// SetChainViaTor ativa ou desativa o encadeamento Tor -> Proxy ao discar proxies upstream.
func (d *RotatingDialer) SetChainViaTor(enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.chainViaTor = enabled
}

// StartSync inicia uma goroutine que sincroniza periodicamente rotas de um RouteFetcher (ex: Store).
func (d *RotatingDialer) StartSync(ctx context.Context, fetcher RouteFetcher, interval time.Duration) {
	if fetcher == nil {
		return
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				routes, err := fetcher(syncCtx)
				cancel()
				if err == nil {
					if len(routes) > 0 {
						d.AddRoutes(routes)
					}
					d.lastSync.Store(d.now().Unix())
				}
			}
		}
	}()
}

// AddRoutes adiciona novas rotas únicas ao pool. Retorna quantas rotas inéditas foram inseridas.
func (d *RotatingDialer) AddRoutes(routes []proxilite.Route) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	added := 0
	for _, r := range routes {
		if r.ProxyURL == nil {
			continue
		}
		key := r.ProxyURL.String()
		if d.seen[key] {
			continue
		}
		d.seen[key] = true
		if r.Label == "" {
			r.Label = r.ProxyURL.Redacted()
		}
		d.entries = append(d.entries, routeEntry{route: r})
		added++
	}
	return added
}

// AliveCount retorna o número de proxies saudáveis (fora de cooldown) no pool.
func (d *RotatingDialer) AliveCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := d.now()
	n := 0
	for _, e := range d.entries {
		if !e.isUnavailable(now) {
			n++
		}
	}
	return n
}

// Routes retorna as URLs dos proxies saudáveis atualmente no pool.
func (d *RotatingDialer) Routes() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := d.now()
	out := make([]string, 0, len(d.entries))
	for _, e := range d.entries {
		if !e.isUnavailable(now) && e.route.ProxyURL != nil {
			out = append(out, e.route.ProxyURL.Redacted())
		}
	}
	return out
}

// Rotate avança o ponteiro ativo para o próximo proxy saudável (e rotaciona sessão Tor se aplicável).
func (d *RotatingDialer) Rotate() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if len(d.entries) > 0 {
		for i := 1; i <= len(d.entries); i++ {
			idx := (d.active + i) % len(d.entries)
			if !d.entries[idx].isUnavailable(now) {
				d.active = idx
				return d.entries[idx].route.Label
			}
		}
	}
	if d.torClient != nil {
		return "tor"
	}
	return ""
}

// Stats retorna um snapshot das estatísticas do dialer.
func (d *RotatingDialer) Stats() Stats {
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := d.now()
	alive := 0
	dead := 0
	cooling := 0
	for _, e := range d.entries {
		if e.dead {
			dead++
		} else if !e.cooldownUntil.IsZero() && now.Before(e.cooldownUntil) {
			cooling++
			dead++
		} else {
			alive++
		}
	}
	activeProxy := ""
	if d.mode == ModeTor {
		activeProxy = "tor"
	} else if len(d.entries) > 0 && d.active < len(d.entries) && !d.entries[d.active].isUnavailable(now) {
		activeProxy = d.entries[d.active].route.Label
	} else if d.torDialer != nil {
		activeProxy = "tor (fallback)"
	}
	return Stats{
		Mode:        d.mode,
		Total:       len(d.entries),
		Alive:       alive,
		Dead:        dead,
		Cooling:     cooling,
		TorEnabled:  d.torDialer != nil,
		ChainViaTor: d.chainViaTor,
		ActiveProxy: activeProxy,
		Requests:    d.requests.Load(),
		OK:          d.reqOK.Load(),
		Errors:      d.reqErr.Load(),
		Retries:     d.reqRetries.Load(),
		LastSync:    d.lastSync.Load(),
	}
}

// DialContext estabelece uma conexão TCP até addr através do proxy ativo ou Tor,
// rotacionando automaticamente em caso de falha do proxy upstream.
func (d *RotatingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	reqNum := d.requests.Add(1)

	d.mu.RLock()
	mode := d.mode
	torDialer := d.torDialer
	chainViaTor := d.chainViaTor
	d.mu.RUnlock()

	if mode == ModeTor {
		conn, err := d.dialTor(ctx, torDialer, network, addr)
		if err != nil {
			d.reqErr.Add(1)
			return nil, err
		}
		d.reqOK.Add(1)
		return conn, nil
	}

	// Em modo hybrid, intercala Tor a cada 4 requisições quando disponível.
	if mode == ModeHybrid && torDialer != nil && reqNum%4 == 0 {
		if conn, err := d.dialTor(ctx, torDialer, network, addr); err == nil {
			d.reqOK.Add(1)
			return conn, nil
		}
	}

	var baseDial dialContextFunc
	if chainViaTor && torDialer != nil {
		baseDial = func(c context.Context, netw, a string) (net.Conn, error) {
			return d.dialTor(c, torDialer, netw, a)
		}
	} else {
		baseDial = (&net.Dialer{Timeout: d.dialTimeout}).DialContext
	}

	// Tenta proxies saudáveis do pool com failover rápido (até 5 tentativas).
	const maxAttempts = 5
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			d.reqRetries.Add(1)
		}
		idx, route, ok := d.pickAlive()
		if !ok {
			break
		}
		conn, err := dialViaProxyWithBase(ctx, baseDial, route.ProxyURL, addr, d.dialTimeout)
		if err == nil {
			d.reqOK.Add(1)
			return conn, nil
		}
		lastErr = err
		d.markFailed(idx)
	}

	// Fallback transparente para Tor se disponível.
	if torDialer != nil {
		conn, err := d.dialTor(ctx, torDialer, network, addr)
		if err == nil {
			d.reqOK.Add(1)
			return conn, nil
		}
		if lastErr == nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("pool falhou (%v); fallback Tor falhou (%w)", lastErr, err)
		}
	}

	d.reqErr.Add(1)
	if lastErr == nil {
		return nil, errors.New("nenhum proxy vivo disponível e Tor não configurado")
	}
	return nil, lastErr
}

func (d *RotatingDialer) pickAlive() (int, proxilite.Route, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(d.entries)
	if n == 0 {
		return -1, proxilite.Route{}, false
	}
	now := d.now()
	for i := 0; i < n; i++ {
		idx := (d.active + i) % n
		if !d.entries[idx].isUnavailable(now) {
			d.active = idx
			return idx, d.entries[idx].route, true
		}
	}
	return -1, proxilite.Route{}, false
}

func (d *RotatingDialer) markFailed(idx int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if idx >= 0 && idx < len(d.entries) {
		if d.cooldown > 0 {
			d.entries[idx].cooldownUntil = d.now().Add(d.cooldown)
		} else {
			d.entries[idx].dead = true
		}
		if len(d.entries) > 1 {
			d.active = (idx + 1) % len(d.entries)
		}
	}
}

func (d *RotatingDialer) dialTor(ctx context.Context, td proxy.Dialer, network, addr string) (net.Conn, error) {
	if td == nil {
		return nil, errors.New("cliente Tor não inicializado")
	}
	if cd, ok := td.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := td.Dial(network, addr)
		ch <- result{c, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type socksBaseDialer struct {
	ctx      context.Context
	baseDial dialContextFunc
	timeout  time.Duration
}

func (s *socksBaseDialer) Dial(network, addr string) (net.Conn, error) {
	conn, err := s.baseDial(s.ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if s.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(s.timeout))
	}
	return conn, nil
}

// dialViaProxy abre um túnel TCP até targetAddr usando um proxy HTTP, HTTPS, SOCKS5 ou SOCKS4/4a.
func dialViaProxy(ctx context.Context, proxyURL *url.URL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	baseDial := (&net.Dialer{Timeout: timeout}).DialContext
	return dialViaProxyWithBase(ctx, baseDial, proxyURL, targetAddr, timeout)
}

// dialViaProxyWithBase abre um túnel TCP até targetAddr usando um proxy HTTP, HTTPS, SOCKS5 ou SOCKS4/4a
// sobre um transporte base arbitrário (ex: conexão direta ou Tor).
func dialViaProxyWithBase(ctx context.Context, baseDial dialContextFunc, proxyURL *url.URL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if proxyURL == nil {
		return nil, errors.New("proxy URL nil")
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	scheme := strings.ToLower(proxyURL.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if proxyURL.User != nil {
			pwd, _ := proxyURL.User.Password()
			auth = &proxy.Auth{
				User:     proxyURL.User.Username(),
				Password: pwd,
			}
		}
		d, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, &socksBaseDialer{
			ctx:      dialCtx,
			baseDial: baseDial,
			timeout:  timeout,
		})
		if err != nil {
			return nil, err
		}
		type dialRes struct {
			conn net.Conn
			err  error
		}
		ch := make(chan dialRes, 1)
		go func() {
			c, dErr := d.Dial("tcp", targetAddr)
			ch <- dialRes{conn: c, err: dErr}
		}()
		select {
		case <-dialCtx.Done():
			go func() {
				res := <-ch
				if res.conn != nil {
					_ = res.conn.Close()
				}
			}()
			return nil, dialCtx.Err()
		case res := <-ch:
			if res.err != nil {
				return nil, res.err
			}
			_ = res.conn.SetDeadline(time.Time{})
			return res.conn, nil
		}

	case "socks4", "socks4a":
		return dialViaSOCKS4(dialCtx, baseDial, proxyURL.Host, targetAddr)

	case "http", "https":
		rawConn, err := baseDial(dialCtx, "tcp", proxyURL.Host)
		if err != nil {
			return nil, err
		}
		var conn net.Conn = rawConn
		if scheme == "https" {
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName:         proxyURL.Hostname(),
				InsecureSkipVerify: true,
			})
			if err := tlsConn.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			conn = tlsConn
		}

		if dl, ok := dialCtx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: targetAddr},
			Host:   targetAddr,
			Header: make(http.Header),
		}
		if proxyURL.User != nil {
			cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String()))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}

		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}

		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT %s retornou HTTP %d", proxyURL.Redacted(), resp.StatusCode)
		}

		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("esquema de proxy não suportado: %s", scheme)
	}
}

func dialViaSOCKS4(ctx context.Context, baseDial dialContextFunc, socks4Host, targetAddr string) (net.Conn, error) {
	conn, err := baseDial(ctx, "tcp", socks4Host)
	if err != nil {
		return nil, fmt.Errorf("falha ao conectar ao proxy socks4 %s: %w", socks4Host, err)
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		_ = conn.Close()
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
		// SOCKS4a com resolução remota de DNS
		req = make([]byte, 9+len(host)+1)
		req[0] = 0x04
		req[1] = 0x01
		binary.BigEndian.PutUint16(req[2:4], uint16(portNum))
		req[4], req[5], req[6], req[7] = 0, 0, 0, 1
		req[8] = 0x00
		copy(req[9:], []byte(host))
		req[9+len(host)] = 0x00
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("falha ao escrever handshake socks4: %w", err)
	}

	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("falha ao ler resposta socks4: %w", err)
	}
	if resp[1] != 0x5A {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 rejeitado com código 0x%02x", resp[1])
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
