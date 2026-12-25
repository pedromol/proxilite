package store

import (
	"context"
	"time"

	"github.com/pedromol/proxilite"
)

// ProxyStore define a interface unificada de persistência de proxies,
// suportando backends como PostgreSQL e Redis/Valkey.
// Implementa também proxilite.Store para uso direto no Harvester.
type ProxyStore interface {
	proxilite.Store

	SaveValid(ctx context.Context, routes []proxilite.Route, ttl time.Duration) (int, error)
	GetValid(ctx context.Context) ([]proxilite.Route, error)
	GetExhausted(ctx context.Context) ([]string, error)
	PurgeDeadFromValid(ctx context.Context) (int64, error)

	Count(ctx context.Context) (int64, error)
	CountDead(ctx context.Context) (int64, error)
	CountExhausted(ctx context.Context) (int64, error)
	CountCandidates(ctx context.Context) (int64, error)

	TryAcquireHarvestLock(ctx context.Context, owner string, ttl time.Duration) (bool, error)
	PushCandidates(ctx context.Context, rawURLs ...string) (int64, error)
	PopCandidates(ctx context.Context, count int64) ([]string, error)
	RequeueExpiredExhausted(ctx context.Context) (int64, error)

	Close() error
}

var (
	_ ProxyStore = (*Store)(nil)
	_ ProxyStore = (*PostgresStore)(nil)
)
