package tor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type mockTransport struct {
	roundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFunc(req)
}

func TestRoundTripper_UserAgentInjection(t *testing.T) {
	var capturedUA string

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			capturedUA = req.Header.Get("User-Agent")
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	client, err := NewClient(
		WithCustomTransport(mock),
		WithUAGenerator(func() string {
			return "CustomHttpxUA/1.0"
		}),
	)
	if err != nil {
		t.Fatalf("unexpected error creating client: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unexpected request error: %v", err)
	}
	defer resp.Body.Close()

	if capturedUA != "CustomHttpxUA/1.0" {
		t.Errorf("expected User-Agent %q, got %q", "CustomHttpxUA/1.0", capturedUA)
	}
}

func TestRoundTripper_CommonHeadersInjection(t *testing.T) {
	var capturedReq *http.Request

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			capturedReq = req
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		},
	}

	client, err := NewClient(
		WithCustomTransport(mock),
		WithCommonHeaders(true),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unexpected request error: %v", err)
	}
	defer resp.Body.Close()

	if capturedReq.Header.Get("User-Agent") == "" {
		t.Error("expected User-Agent to be populated by httpx.CommonHeaders")
	}
	if capturedReq.Header.Get("Accept-Encoding") != "gzip" {
		t.Errorf("expected Accept-Encoding gzip, got %q", capturedReq.Header.Get("Accept-Encoding"))
	}
	if capturedReq.Header.Get("DNT") != "1" {
		t.Errorf("expected DNT 1, got %q", capturedReq.Header.Get("DNT"))
	}
}

func TestClient_Check_MockSuccess(t *testing.T) {
	expectedResult := CheckResult{
		IsTor: true,
		IP:    "198.51.100.1",
	}

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			data, _ := json.Marshal(expectedResult)
			rec.Write(data)
			return rec.Result(), nil
		},
	}

	client, err := NewClient(
		WithCustomTransport(mock),
	)
	if err != nil {
		t.Fatalf("unexpected client error: %v", err)
	}

	res, err := client.Check(context.Background())
	if err != nil {
		t.Fatalf("unexpected check error: %v", err)
	}

	if !res.IsTor {
		t.Errorf("expected IsTor to be true")
	}
	if res.IP != expectedResult.IP {
		t.Errorf("expected IP %s, got %s", expectedResult.IP, res.IP)
	}
}

func TestClient_Check_Non200(t *testing.T) {
	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusServiceUnavailable)
			rec.WriteString("Service Unavailable")
			return rec.Result(), nil
		},
	}

	client, err := NewClient(
		WithCustomTransport(mock),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = client.Check(context.Background())
	if err == nil {
		t.Fatal("expected error on non-200 check response, got nil")
	}
}

func TestNewTransport_AddressPrefixes(t *testing.T) {
	tests := []string{
		"127.0.0.1:9050",
		"socks5://127.0.0.1:9050",
		"socks5h://127.0.0.1:9050",
	}

	for _, addr := range tests {
		tr, err := NewTransport(addr)
		if err != nil {
			t.Errorf("NewTransport(%q) failed: %v", addr, err)
		}
		if tr == nil {
			t.Errorf("NewTransport(%q) returned nil transport", addr)
		}
	}
}

func TestClient_BanExitIP(t *testing.T) {
	client := &Client{
		bannedExits: make(map[string]time.Time),
	}

	client.BanExitIP("198.51.100.1", 1*time.Minute)
	client.BanExitIP("198.51.100.2", -1*time.Minute) // já expirado

	client.mu.Lock()
	defer client.mu.Unlock()

	if !client.isExitBannedLocked("198.51.100.1") {
		t.Error("expected 198.51.100.1 to be banned")
	}
	if client.isExitBannedLocked("198.51.100.2") {
		t.Error("expected 198.51.100.2 to not be banned (expired)")
	}
	if client.isExitBannedLocked("198.51.100.3") {
		t.Error("expected 198.51.100.3 to not be banned (not in map)")
	}
}

func TestClient_Reconnect_DeduplicationAndBanning(t *testing.T) {
	ips := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	idx := 0

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			currIP := ips[idx%len(ips)]
			idx++

			res := CheckResult{
				IsTor: true,
				IP:    currIP,
			}
			data, _ := json.Marshal(res)
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			rec.Write(data)
			return rec.Result(), nil
		},
	}

	client, err := NewClient(
		WithCustomTransport(mock),
	)
	if err != nil {
		t.Fatalf("unexpected client error: %v", err)
	}

	// 1. Simula que o IP anterior era 198.51.100.1
	client.mu.Lock()
	client.lastExitIP = "198.51.100.1"
	client.mu.Unlock()

	// 2. Bane o IP 198.51.100.2
	client.BanExitIP("198.51.100.2", 10*time.Minute)

	// 3. Reconnect deve rejeitar 198.51.100.1 (mesmo que prevIP), rejeitar 198.51.100.2 (banido) e aceitar 198.51.100.3
	res, err := client.Reconnect(context.Background())
	if err != nil {
		t.Fatalf("unexpected reconnect error: %v", err)
	}

	if res.IP != "198.51.100.3" {
		t.Errorf("expected exit IP to be 198.51.100.3, got %s", res.IP)
	}
	if client.LastExitIP() != "198.51.100.3" {
		t.Errorf("expected LastExitIP() to be 198.51.100.3, got %s", client.LastExitIP())
	}
}

func TestIntegration_RealTorCheck(t *testing.T) {
	t.Skip("skipping live Tor network integration test in unit test suite")
}

func TestIntegration_RealTorReconnect(t *testing.T) {
	t.Skip("skipping live Tor network integration test in unit test suite")
}
