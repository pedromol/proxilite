package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pedromol/proxilite"
)

// HTTPProxy serve requisições HTTP de proxy (forward HTTP plano + túnel HTTPS CONNECT)
// roteando todas as conexões de saída pelo RotatingDialer.
type HTTPProxy struct {
	dialer    *RotatingDialer
	transport *http.Transport
}

// NewHTTPProxy cria um handler HTTP proxy usando o RotatingDialer informado.
func NewHTTPProxy(dialer *RotatingDialer) *HTTPProxy {
	return &HTTPProxy{
		dialer: dialer,
		transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     false,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
	}
}

// ServeHTTP trata requisições CONNECT (HTTPS/TCP) e forward HTTP plano.
func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(w, "proxilite HTTP proxy: use como HTTP_PROXY/HTTPS_PROXY", http.StatusBadRequest)
		return
	}
	p.handleHTTP(w, r)
}

func (p *HTTPProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}

	upstream, err := p.dialer.DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		http.Error(w, "proxy dial error: "+err.Error(), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}

	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, bufRW.Reader, int64(bufRW.Reader.Buffered())); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			return
		}
	}

	relayBidirectional(clientConn, upstream)
}

func (p *HTTPProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "proxy upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go copySide(b, a)
	go copySide(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// NewAdminMux cria o router HTTP da API de gerenciamento (/health, /status, /proxies, /rotate, /proxies/harvest).
func NewAdminMux(dialer *RotatingDialer, triggerHarvest func()) *http.ServeMux {
	mux := http.NewServeMux()

	statsHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(dialer.Stats())
	}
	mux.HandleFunc("/health", statsHandler)
	mux.HandleFunc("/status", statsHandler)

	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"stats":   dialer.Stats(),
				"proxies": dialer.Routes(),
			})
		case http.MethodPost:
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var routes []proxilite.Route
			var jsonPayload struct {
				Proxies []string `json:"proxies"`
			}
			if err := json.Unmarshal(body, &jsonPayload); err == nil && len(jsonPayload.Proxies) > 0 {
				for _, line := range jsonPayload.Proxies {
					if route, ok := proxilite.ParseRoute(line); ok {
						routes = append(routes, route)
					}
				}
			} else {
				routes, _ = proxilite.LoadRoutesFromBytes(body)
			}
			added := dialer.AddRoutes(routes)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"added": added,
				"stats": dialer.Stats(),
			})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/rotate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		active := dialer.Rotate()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"active_proxy": active,
			"stats":        dialer.Stats(),
		})
	})

	mux.HandleFunc("/proxies/harvest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if triggerHarvest != nil {
			go triggerHarvest()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "harvest_triggered"})
	})

	return mux
}
