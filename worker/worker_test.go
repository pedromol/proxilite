package worker

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pedromol/proxilite"
	"github.com/pedromol/proxilite/store"
	"github.com/redis/go-redis/v9"
)

func TestWorker_CollectValidateAndClassify(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	st := store.NewWithClient(rdb, "test:proxies", time.Hour)

	var collectedCalls atomic.Int32
	collectFn := func(ctx context.Context) ([]string, error) {
		collectedCalls.Add(1)
		return []string{
			"http://10.0.0.1:8080",
			"http://10.0.0.2:8080",
			"http://10.0.0.3:8080",
		}, nil
	}

	probe := func(ctx context.Context, proxyURL string) (bool, bool, error) {
		switch proxyURL {
		case "http://10.0.0.1:8080":
			return true, false, nil
		case "http://10.0.0.2:8080":
			return false, true, errors.New("429 quota")
		default:
			return false, false, errors.New("dial timeout")
		}
	}

	var validatedCount atomic.Int32
	var discardedCount atomic.Int32
	w := New(Config{
		WorkerID:          "w-test-1",
		Concurrency:       3,
		CoordTick:         50 * time.Millisecond,
		EmptyPopDelay:     30 * time.Millisecond,
		MinQueueTarget:    2,
		ClaimBatchSize:    10,
		HarvestLockTTL:    5 * time.Second,
		ValidTTL:          time.Hour,
		ExhaustedCooldown: time.Hour,
		Hooks: &proxilite.Hooks{
			OnValidatedOK: func(string) { validatedCount.Add(1) },
			OnDiscarded:   func(string, string, int, bool) { discardedCount.Add(1) },
		},
	}, st, probe, collectFn)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if validatedCount.Load() == 1 && discardedCount.Load() == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	if collectedCalls.Load() != 1 {
		t.Fatalf("expected collectFn to run once due to harvest lock, got %d", collectedCalls.Load())
	}

	validCount, _ := st.Count(context.Background())
	exhaustedCount, _ := st.CountExhausted(context.Background())
	deadCount, _ := st.CountDead(context.Background())

	if validCount != 1 || exhaustedCount != 1 || deadCount != 1 {
		t.Fatalf("unexpected store counts: valid=%d exhausted=%d dead=%d", validCount, exhaustedCount, deadCount)
	}
}
