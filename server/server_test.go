package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pedromol/proxilite"
	"golang.org/x/net/proxy"
)

type directMockDialer struct{}

func (directMockDialer) Dial(network, addr string) (net.Conn, error) {
	return net.DialTimeout(network, addr, 3*time.Second)
}

func TestHTTPProxy_PlainAndConnectWithFailover(t *testing.T) {
	// Target HTTP server
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-from-target")
	}))
	defer target.Close()

	// Working upstream HTTP proxy (supports CONNECT + plain)
	workingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			conn, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = conn.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			relayBidirectional(clientConn, conn)
			return
		}
		http.Error(w, "expected CONNECT", http.StatusBadRequest)
	}))
	defer workingUpstream.Close()

	// Dead upstream proxy (closed listener)
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	deadURL, _ := url.Parse("http://" + deadAddr)
	goodURL, _ := url.Parse(workingUpstream.URL)

	dialer := NewRotatingDialer(ModePool, nil, 2*time.Second)
	dialer.AddRoutes([]proxilite.Route{
		{Label: "dead", ProxyURL: deadURL},
		{Label: "good", ProxyURL: goodURL},
	})

	proxySrv := httptest.NewServer(NewHTTPProxy(dialer))
	defer proxySrv.Close()

	pURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("proxy GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-from-target" {
		t.Fatalf("unexpected body: %q", string(body))
	}

	stats := dialer.Stats()
	if stats.Dead != 1 || stats.Alive != 1 {
		t.Fatalf("expected 1 dead and 1 alive after failover, got %+v", stats)
	}
}

func TestSOCKS5Server_ConnectViaTorMode(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socks5-ok")
	}))
	defer target.Close()

	dialer := NewRotatingDialer(ModeTor, nil, 2*time.Second)
	dialer.SetTorDialer(directMockDialer{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = NewSOCKS5Server(dialer).Serve(ctx, ln)
	}()

	socksDialer, err := proxy.SOCKS5("tcp", ln.Addr().String(), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks5 client init failed: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{Dial: socksDialer.Dial},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("socks5 GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "socks5-ok" {
		t.Fatalf("unexpected body: %q", string(body))
	}
}

func TestAdminMux_AddAndRotate(t *testing.T) {
	dialer := NewRotatingDialer(ModePool, nil, 2*time.Second)
	adminSrv := httptest.NewServer(NewAdminMux(dialer, nil))
	defer adminSrv.Close()

	// POST /proxies (plain text)
	resp, err := http.Post(adminSrv.URL+"/proxies", "text/plain", strings.NewReader("http://1.1.1.1:8080\nsocks5://2.2.2.2:1080\n"))
	if err != nil {
		t.Fatalf("POST /proxies failed: %v", err)
	}
	resp.Body.Close()

	// GET /health
	hResp, err := http.Get(adminSrv.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	var st Stats
	_ = json.NewDecoder(hResp.Body).Decode(&st)
	hResp.Body.Close()
	if st.Alive != 2 {
		t.Fatalf("expected 2 alive proxies, got %+v", st)
	}

	// POST /rotate
	rResp, err := http.Post(adminSrv.URL+"/rotate", "application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("POST /rotate failed: %v", err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rotate, got %d", rResp.StatusCode)
	}

	// GET /status
	sResp, err := http.Get(adminSrv.URL + "/status")
	if err != nil {
		t.Fatalf("GET /status failed: %v", err)
	}
	var st2 Stats
	_ = json.NewDecoder(sResp.Body).Decode(&st2)
	sResp.Body.Close()
	if st2.Alive != 2 {
		t.Fatalf("expected 2 alive proxies on /status, got %+v", st2)
	}
}

func TestRotatingDialer_CooldownRecoveryAndStartSync(t *testing.T) {
	now := time.Now()
	dialer := NewRotatingDialer(ModePool, nil, 500*time.Millisecond)
	dialer.nowFunc = func() time.Time { return now }
	dialer.SetCooldown(1 * time.Minute)

	u, _ := url.Parse("http://127.0.0.1:1")
	dialer.AddRoutes([]proxilite.Route{{Label: "r1", ProxyURL: u}})

	dialer.markFailed(0)
	st := dialer.Stats()
	if st.Cooling != 1 || st.Alive != 0 {
		t.Fatalf("expected 1 cooling and 0 alive, got %+v", st)
	}

	// Avança o relógio além do cooldown
	now = now.Add(2 * time.Minute)
	st = dialer.Stats()
	if st.Cooling != 0 || st.Alive != 1 {
		t.Fatalf("expected route to recover after cooldown, got %+v", st)
	}

	// Testa StartSync adicionando rota dinamicamente
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u2, _ := url.Parse("http://127.0.0.2:8080")
	dialer.StartSync(ctx, func(context.Context) ([]proxilite.Route, error) {
		return []proxilite.Route{{Label: "r2", ProxyURL: u2}}, nil
	}, 20*time.Millisecond)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if dialer.Stats().Total == 2 && dialer.Stats().LastSync > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if dialer.Stats().Total != 2 || dialer.Stats().LastSync == 0 {
		t.Fatalf("StartSync did not sync route: %+v", dialer.Stats())
	}
}

type recordingTorDialer struct {
	calledAddr string
}

func (r *recordingTorDialer) Dial(network, addr string) (net.Conn, error) {
	r.calledAddr = addr
	return net.DialTimeout(network, addr, 3*time.Second)
}

func TestRotatingDialer_ChainViaTorAndSOCKS4(t *testing.T) {
	// Target HTTP server
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-tor-and-socks4")
	}))
	defer target.Close()

	// Mock SOCKS4 server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks4 mock listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				hdr := make([]byte, 9)
				if _, err := io.ReadFull(client, hdr); err != nil {
					return
				}
				// hdr[0]==0x04, hdr[1]==0x01, port=hdr[2:4], ip=hdr[4:8], null=hdr[8]
				port := int(hdr[2])<<8 | int(hdr[3])
				ip := net.IP(hdr[4:8]).String()
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 3*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				_, _ = client.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
				relayBidirectional(client, upstream)
			}(c)
		}
	}()

	recTor := &recordingTorDialer{}
	dialer := NewRotatingDialer(ModePool, nil, 3*time.Second)
	dialer.SetTorDialer(recTor)
	dialer.SetChainViaTor(true)

	socks4URL, _ := url.Parse("socks4://" + ln.Addr().String())
	dialer.AddRoutes([]proxilite.Route{{Label: "s4", ProxyURL: socks4URL}})

	client := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("GET via Tor->SOCKS4 failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "via-tor-and-socks4" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if recTor.calledAddr != ln.Addr().String() {
		t.Fatalf("expected Tor dialer to dial SOCKS4 proxy %s, got %s", ln.Addr().String(), recTor.calledAddr)
	}
	st := dialer.Stats()
	if st.Requests != 1 || st.OK != 1 || !st.ChainViaTor {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
