package store

import (
	"context"
	"testing"
	"time"
)

func TestPostgresStore_NilSafeAndEmptyURL(t *testing.T) {
	ctx := context.Background()

	st, err := NewPostgres(ctx, "")
	if err != nil {
		t.Fatalf("expected nil error for empty URL, got %v", err)
	}
	if st != nil {
		t.Fatalf("expected nil store for empty URL, got %+v", st)
	}

	// Todos os métodos em *PostgresStore nil devem ser seguros (no-op).
	if n, err := st.SaveValid(ctx, nil, time.Hour); err != nil || n != 0 {
		t.Fatalf("nil SaveValid: %d, %v", n, err)
	}
	if n, err := st.SaveRaw(ctx, time.Hour, "http://1.2.3.4:8080"); err != nil || n != 0 {
		t.Fatalf("nil SaveRaw: %d, %v", n, err)
	}
	if routes, err := st.GetValid(ctx); err != nil || len(routes) != 0 {
		t.Fatalf("nil GetValid: %v, %v", routes, err)
	}
	if dead, err := st.GetDead(ctx); err != nil || len(dead) != 0 {
		t.Fatalf("nil GetDead: %v, %v", dead, err)
	}
	if n, err := st.SaveDead(ctx, time.Hour, "http://1.2.3.4:8080"); err != nil || n != 0 {
		t.Fatalf("nil SaveDead: %d, %v", n, err)
	}
	if err := st.MarkExhausted(ctx, "http://1.2.3.4:8080", time.Hour); err != nil {
		t.Fatalf("nil MarkExhausted: %v", err)
	}
	if ex, err := st.GetExhausted(ctx); err != nil || len(ex) != 0 {
		t.Fatalf("nil GetExhausted: %v, %v", ex, err)
	}
	if n, err := st.PushCandidates(ctx, "http://1.2.3.4:8080"); err != nil || n != 0 {
		t.Fatalf("nil PushCandidates: %d, %v", n, err)
	}
	if popped, err := st.PopCandidates(ctx, 10); err != nil || len(popped) != 0 {
		t.Fatalf("nil PopCandidates: %v, %v", popped, err)
	}
	if ok, err := st.TryAcquireHarvestLock(ctx, "w1", time.Minute); err != nil || ok {
		t.Fatalf("nil TryAcquireHarvestLock: %v, %v", ok, err)
	}
	if n, err := st.RequeueExpiredExhausted(ctx); err != nil || n != 0 {
		t.Fatalf("nil RequeueExpiredExhausted: %d, %v", n, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestPostgresStore_InvalidURL(t *testing.T) {
	_, err := NewPostgres(context.Background(), "://invalid-url")
	if err == nil {
		t.Fatal("expected error for invalid database URL")
	}
}
