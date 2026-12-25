package proxilite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pedromol/proxilite/tor"
)

type mockTransport struct {
	roundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFunc(req)
}

func TestHarvester_RateLimitAndAppend(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "proxifly_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var requestCount int32

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			count := atomic.AddInt32(&requestCount, 1)

			// Tor check requests
			if strings.Contains(req.URL.Path, "api/ip") {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				res := tor.CheckResult{IsTor: true, IP: "198.51.100.1"}
				d, _ := json.Marshal(res)
				rec.Write(d)
				return rec.Result(), nil
			}

			// Proxifly requests:
			// First request: returns 2 proxies
			// Second request: simulates rate limit 429
			// Third request: returns 2 new proxies
			rec := httptest.NewRecorder()
			if count == 2 {
				rec.WriteHeader(http.StatusTooManyRequests)
				rec.WriteString(`{"error": "Too Many Requests", "message": "rate limit exceeded"}`)
				return rec.Result(), nil
			}

			rec.WriteHeader(http.StatusOK)
			var proxies []ProxyEntry
			if count <= 1 {
				proxies = []ProxyEntry{
					{Proxy: "http://1.1.1.1:8080", Protocol: "http"},
					{Proxy: "http://2.2.2.2:8080", Protocol: "http"},
				}
			} else {
				proxies = []ProxyEntry{
					{Proxy: "http://3.3.3.3:8080", Protocol: "http"},
					{Proxy: "http://4.4.4.4:8080", Protocol: "http"},
				}
			}
			d, _ := json.Marshal(proxies)
			rec.Write(d)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(mock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	logs := []string{}
	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   2,
		TargetCount: 4,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Logger: func(format string, args ...interface{}) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	}

	harvester := NewHarvester(torClient, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 4 {
		t.Errorf("expected 4 saved proxies, got %d", saved)
	}

	content, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 4 {
		t.Errorf("expected 4 lines in file, got %d: %q", len(lines), lines)
	}

	// Verify rate limit log was triggered
	foundRateLimitLog := false
	for _, l := range logs {
		if strings.Contains(l, "Rate limit detected") {
			foundRateLimitLog = true
			break
		}
	}
	if !foundRateLimitLog {
		t.Error("expected rate limit detection in logs")
	}
}

func TestHarvester_CountryEmptyNoTorRotate(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "proxifly_country_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "us_proxies.txt")

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			// API returns empty array []
			if strings.Contains(req.URL.Host, "api.example.invalid") {
				rec.WriteHeader(http.StatusOK)
				rec.WriteString("[]")
				return rec.Result(), nil
			}
			// Repo returns list of US proxies
			if strings.Contains(req.URL.Host, "raw.githubusercontent.com") {
				rec.WriteHeader(http.StatusOK)
				rec.WriteString("socks5://1.1.1.1:1080\nsocks5://2.2.2.2:1080\n")
				return rec.Result(), nil
			}
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(mock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	logs := []string{}
	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		Country:     "US",
		BatchSize:   20,
		TargetCount: 2,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Logger: func(format string, args ...interface{}) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	}

	harvester := NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 2 {
		t.Errorf("expected 2 saved proxies, got %d", saved)
	}

	// Ensure no unexpected Tor rotation happened
	for _, l := range logs {
		if strings.Contains(l, "all duplicates, rotating Tor") {
			t.Errorf("unexpected Tor rotation log found: %s", l)
		}
	}
}

func TestHarvestProxies_RequiresTor(t *testing.T) {
	// Com Tor indisponível, HarvestProxies deve retornar erro e nunca expor o IP real com direct
	_, err := HarvestProxies(context.Background(), "127.0.0.1:59999", "/tmp/nonexistent_proxies.txt", 5)
	if err == nil {
		t.Fatal("esperava erro ao tentar colher com Tor indisponível")
	}
	if !strings.Contains(err.Error(), "Tor obrigatório") {
		t.Fatalf("mensagem de erro inesperada: %v", err)
	}
}

func TestHarvester_WithScraperProxy_BypassesTor(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "scraper_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var torCalledForProxifly atomic.Bool
	torMock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Host, "api.example.invalid") {
				torCalledForProxifly.Store(true)
			}
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(torMock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	var scraperCalled atomic.Bool
	scraperMockClient := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				scraperCalled.Store(true)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				proxies := []ProxyEntry{
					{Proxy: "http://10.10.10.1:8080", Protocol: "http"},
					{Proxy: "http://10.10.10.2:8080", Protocol: "http"},
				}
				d, _ := json.Marshal(proxies)
				rec.Write(d)
				return rec.Result(), nil
			},
		},
	}

	scraperURL, _ := url.Parse("http://recycled-proxy:8080")
	scrapers := []Route{
		{Label: "recycled-1", ProxyURL: scraperURL},
	}

	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   2,
		TargetCount: 2,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Scrapers:    scrapers,
		ScraperClientFn: func(route Route) *http.Client {
			return scraperMockClient
		},
	}

	harvester := NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 2 {
		t.Fatalf("esperava 2 proxies salvos via scraper, obteve %d", saved)
	}

	if !scraperCalled.Load() {
		t.Fatal("esperava que o scraper proxy reciclado tivesse sido chamado!")
	}

	if torCalledForProxifly.Load() {
		t.Fatal("tor NUNCA deve ser chamado quando os scrapers respondem com sucesso!")
	}
}

func TestHarvester_ScraperRateLimit_FallbacksToTor(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "scraper_fallback_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var torCalled atomic.Bool
	torMock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Host, "api.example.invalid") {
				torCalled.Store(true)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				proxies := []ProxyEntry{
					{Proxy: "http://20.20.20.1:8080", Protocol: "http"},
				}
				d, _ := json.Marshal(proxies)
				rec.Write(d)
				return rec.Result(), nil
			}
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(torMock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	// Scraper retorna 429
	scraperMockClient := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusTooManyRequests)
				rec.WriteString(`{"error": "rate limit on scraper"}`)
				return rec.Result(), nil
			},
		},
	}

	scraperURL, _ := url.Parse("http://exhausted-proxy:8080")
	scrapers := []Route{
		{Label: "exhausted-1", ProxyURL: scraperURL},
	}

	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   1,
		TargetCount: 1,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Scrapers:    scrapers,
		ScraperClientFn: func(route Route) *http.Client {
			return scraperMockClient
		},
	}

	harvester := NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 1 {
		t.Fatalf("esperava 1 proxy salvo via Tor fallback, obteve %d", saved)
	}

	if !torCalled.Load() {
		t.Fatal("esperava que o Tor fosse acionado como fallback quando o scraper sofre rate limit!")
	}
}

func TestHarvester_MultiScraper_FailoverThenSuccess(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "scraper_failover_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var torCalled atomic.Bool
	torMock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			torCalled.Store(true)
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(torMock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	u1, _ := url.Parse("http://scraper1:8080")
	u2, _ := url.Parse("http://scraper2:8080")
	scrapers := []Route{
		{Label: "scraper-bad", ProxyURL: u1},
		{Label: "scraper-good", ProxyURL: u2},
	}

	var badCalled, goodCalled atomic.Bool

	clientBad := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				badCalled.Store(true)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusBadGateway) // 502
				rec.WriteString(`bad gateway`)
				return rec.Result(), nil
			},
		},
	}

	clientGood := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				goodCalled.Store(true)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				proxies := []ProxyEntry{
					{Proxy: "http://30.30.30.1:8080", Protocol: "http"},
				}
				d, _ := json.Marshal(proxies)
				rec.Write(d)
				return rec.Result(), nil
			},
		},
	}

	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   1,
		TargetCount: 1,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Scrapers:    scrapers,
		ScraperClientFn: func(route Route) *http.Client {
			if route.Label == "scraper-bad" {
				return clientBad
			}
			return clientGood
		},
	}

	harvester := NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 1 {
		t.Fatalf("esperava 1 proxy salvo, obteve %d", saved)
	}

	if !badCalled.Load() {
		t.Error("esperava que o scraper ruim tivesse sido tentado primeiro")
	}
	if !goodCalled.Load() {
		t.Error("esperava que o scraper bom tivesse sido acionado no failover")
	}
	if torCalled.Load() {
		t.Error("Tor NUNCA deve ser chamado quando um segundo scraper tem sucesso")
	}
}

func TestHarvester_ScraperBodyRateLimit_Exhausted(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "scraper_body_rl_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var torCalled atomic.Bool
	torMock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Host, "api.example.invalid") {
				torCalled.Store(true)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				proxies := []ProxyEntry{
					{Proxy: "http://40.40.40.1:8080", Protocol: "http"},
				}
				d, _ := json.Marshal(proxies)
				rec.Write(d)
				return rec.Result(), nil
			}
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(torMock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	// Scraper retorna HTTP 200 mas com mensagem de rate limit no body
	var scraperCallCount atomic.Int32
	scraperMockClient := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				scraperCallCount.Add(1)
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				rec.WriteString(`{"error": "Too Many Requests", "message": "rate limit reached"}`)
				return rec.Result(), nil
			},
		},
	}

	u, _ := url.Parse("http://scraper-body-limit:8080")
	scrapers := []Route{
		{Label: "scraper-body", ProxyURL: u},
	}

	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   1,
		TargetCount: 1,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Scrapers:    scrapers,
		ScraperClientFn: func(route Route) *http.Client {
			return scraperMockClient
		},
	}

	harvester := NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	saved, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("harvester failed: %v", err)
	}

	if saved != 1 {
		t.Fatalf("esperava 1 proxy salvo pelo Tor, obteve %d", saved)
	}

	if !torCalled.Load() {
		t.Error("esperava fallback para o Tor após esgotamento por rate limit no body do scraper")
	}

	// O scraper deve ter sido tentado apenas 1 vez e marcado como exhausted
	if count := scraperCallCount.Load(); count != 1 {
		t.Errorf("scraper deveria ser tentado 1 vez e marcado como exausto, foi tentado %d vezes", count)
	}
}

func TestHarvester_AllScrapersExhausted_NoTor_ReturnsError(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "all_scrapers_fail_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	clientFail := &http.Client{
		Transport: &mockTransport{
			roundTripFunc: func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusServiceUnavailable)
				return rec.Result(), nil
			},
		},
	}

	u, _ := url.Parse("http://failing-scraper:8080")
	scrapers := []Route{
		{Label: "failing-1", ProxyURL: u},
	}

	cfg := Config{
		OutputFile:  outFile,
		Format:      "txt",
		BatchSize:   1,
		TargetCount: 1,
		Delay:       10 * time.Millisecond,
		APIURL:           "https://api.example.invalid/proxy",
		FallbackRepoBase: "https://raw.githubusercontent.com/example/proxies/main",
		Scrapers:    scrapers,
		ScraperClientFn: func(route Route) *http.Client {
			return clientFail
		},
	}

	// torClient é nil propositalmente
	harvester := NewHarvester(nil, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = harvester.Run(ctx)
	if err == nil {
		t.Fatal("esperava erro quando todos os scrapers falham e torClient é nil")
	}
	if !strings.Contains(err.Error(), "todos os scrapers proxies reciclados estão exaustos") {
		t.Fatalf("mensagem de erro inesperada: %v", err)
	}
}
