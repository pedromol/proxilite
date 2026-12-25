package proxilite_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pedromol/proxilite"
	"github.com/pedromol/proxilite/store"
	"github.com/pedromol/proxilite/tor"
	"github.com/redis/go-redis/v9"
)

type extMockTransport struct {
	roundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *extMockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFunc(req)
}

func TestHarvester_ParallelWorkersAndStore(t *testing.T) {
	mr := miniredis.RunT(t)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	redisStore := store.NewWithClient(rdb, "test:harvester:proxies", 12*time.Hour)

	tmpDir, err := os.MkdirTemp("", "proxifly_parallel_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	outFile := filepath.Join(tmpDir, "proxies.txt")

	var reqIndex atomic.Int32
	mock := &extMockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			idx := reqIndex.Add(1)
			proxies := []proxilite.ProxyEntry{
				{Proxy: fmt.Sprintf("http://10.0.%d.1:8080", idx), Protocol: "http"},
				{Proxy: fmt.Sprintf("http://10.0.%d.2:8080", idx), Protocol: "http"},
			}
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			d, _ := json.Marshal(proxies)
			rec.Write(d)
			return rec.Result(), nil
		},
	}

	torClient, err := tor.NewClient(tor.WithCustomTransport(mock))
	if err != nil {
		t.Fatalf("failed to create tor client: %v", err)
	}

	cfg := proxilite.Config{
		OutputFile:      outFile,
		Format:          "txt",
		BatchSize:       2,
		TargetCount:     6,
		Delay:           5 * time.Millisecond,
		APIURL:          "https://api.example.invalid/proxy",
		ValidateProxies: false,
		HarvestWorkers:  3,
		Store:           redisStore,
		StoreTTL:        12 * time.Hour,
	}

	harvester := proxilite.NewHarvester(torClient, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	collected, err := harvester.Run(ctx)
	if err != nil {
		t.Fatalf("unexpected harvester error: %v", err)
	}
	if collected < 6 {
		t.Fatalf("expected at least 6 collected proxies, got %d", collected)
	}

	// Verifica se foram salvos no Redis
	count, err := redisStore.Count(context.Background())
	if err != nil {
		t.Fatalf("error getting count from redis store: %v", err)
	}
	if count < 6 {
		t.Errorf("expected at least 6 proxies in redis store, got %d", count)
	}

	valid, err := redisStore.GetValid(context.Background())
	if err != nil {
		t.Fatalf("error getting valid from redis store: %v", err)
	}
	if len(valid) < 6 {
		t.Errorf("expected at least 6 valid routes, got %d", len(valid))
	}
}
