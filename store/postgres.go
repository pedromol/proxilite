package store

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pedromol/proxilite"
)

const (
	DefaultPostgresLockName            = "proxilite:harvest"
	DefaultPostgresStaleTestingTimeout = 5 * time.Minute
	DefaultPostgresProvenMaxFails      = 3
	DefaultPostgresProvenRetryDelay    = 15 * time.Minute
)

// PostgresConfig configura o backend PostgreSQL.
type PostgresConfig struct {
	DatabaseURL         string
	LockName            string
	ExhaustedCooldown   time.Duration
	StaleTestingTimeout time.Duration
	ProvenMaxFails      int
	ProvenRetryDelay    time.Duration
	MaxConns            int32
}

// PostgresStore implementa ProxyStore sobre PostgreSQL com armazenamento permanente de mortos,
// fila concorrente de candidatos com FOR UPDATE SKIP LOCKED, lock distribuído de coleta e
// requeue automático de proxies exaustos após Retry-After ou presos em 'testing'.
type PostgresStore struct {
	pool                *pgxpool.Pool
	lockName            string
	exhaustedCooldown   time.Duration
	staleTestingTimeout time.Duration
	provenMaxFails      int
	provenRetryDelay    time.Duration
}

// NewPostgres conecta ao PostgreSQL com configuração padrão usando apenas databaseURL.
// Se databaseURL for vazia, retorna (nil, nil).
func NewPostgres(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	return NewPostgresWithConfig(ctx, PostgresConfig{DatabaseURL: databaseURL})
}

// NewPostgresWithConfig conecta ao PostgreSQL, configura o pool e garante que o schema esteja criado.
func NewPostgresWithConfig(ctx context.Context, cfg PostgresConfig) (*PostgresStore, error) {
	if cfg.DatabaseURL == "" {
		return nil, nil
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL inválida: %w", err)
	}

	maxConns := cfg.MaxConns
	if maxConns <= 0 {
		maxConns = 4
	}
	if poolCfg.MaxConns == 0 || poolCfg.MaxConns > maxConns {
		poolCfg.MaxConns = maxConns
	}
	poolCfg.MinConns = 0
	poolCfg.MaxConnIdleTime = 2 * time.Minute
	poolCfg.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("falha ao criar pool Postgres: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("falha ao conectar no Postgres: %w", err)
	}

	lockName := cfg.LockName
	if lockName == "" {
		lockName = DefaultPostgresLockName
	}
	exhaustedCooldown := cfg.ExhaustedCooldown
	if exhaustedCooldown <= 0 {
		exhaustedCooldown = DefaultTTL
	}
	staleTimeout := cfg.StaleTestingTimeout
	if staleTimeout <= 0 {
		staleTimeout = DefaultPostgresStaleTestingTimeout
	}
	provenMaxFails := cfg.ProvenMaxFails
	if provenMaxFails <= 0 {
		provenMaxFails = DefaultPostgresProvenMaxFails
	}
	provenRetryDelay := cfg.ProvenRetryDelay
	if provenRetryDelay <= 0 {
		provenRetryDelay = DefaultPostgresProvenRetryDelay
	}

	s := &PostgresStore{
		pool:                pool,
		lockName:            lockName,
		exhaustedCooldown:   exhaustedCooldown,
		staleTestingTimeout: staleTimeout,
		provenMaxFails:      provenMaxFails,
		provenRetryDelay:    provenRetryDelay,
	}
	if err := s.ensureSchema(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("falha ao inicializar schema Postgres: %w", err)
	}

	return s, nil
}

func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS proxies (
	url            TEXT PRIMARY KEY,
	status         TEXT NOT NULL,
	retry_after_at TIMESTAMPTZ,
	claimed_at     TIMESTAMPTZ,
	last_error     TEXT,
	ever_validated BOOLEAN NOT NULL DEFAULT FALSE,
	fail_count     INT NOT NULL DEFAULT 0,
	updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE proxies ADD COLUMN IF NOT EXISTS ever_validated BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE proxies ADD COLUMN IF NOT EXISTS fail_count INT NOT NULL DEFAULT 0;

UPDATE proxies
SET ever_validated = TRUE
WHERE status IN ('valid', 'exhausted') AND NOT ever_validated;

CREATE INDEX IF NOT EXISTS idx_proxies_candidate ON proxies (updated_at) WHERE status = 'candidate';
CREATE INDEX IF NOT EXISTS idx_proxies_valid     ON proxies (updated_at) WHERE status = 'valid';
CREATE INDEX IF NOT EXISTS idx_proxies_exhausted ON proxies (retry_after_at) WHERE status = 'exhausted';
CREATE INDEX IF NOT EXISTS idx_proxies_testing   ON proxies (claimed_at) WHERE status = 'testing';
CREATE INDEX IF NOT EXISTS idx_proxies_dead      ON proxies (url) WHERE status = 'dead';

CREATE TABLE IF NOT EXISTS harvest_locks (
	name       TEXT PRIMARY KEY,
	owner      TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL
);
`
	_, err := s.pool.Exec(ctx, ddl)
	return err
}

// Key retorna o identificador lógico do store (compatibilidade com proxilite.Store).
func (s *PostgresStore) Key() string {
	if s == nil {
		return ""
	}
	return s.lockName
}

// SaveValid insere ou promove rotas válidas para o status 'valid'.
func (s *PostgresStore) SaveValid(ctx context.Context, routes []proxilite.Route, _ time.Duration) (int, error) {
	if s == nil || s.pool == nil || len(routes) == 0 {
		return 0, nil
	}
	urls := make([]string, 0, len(routes))
	for _, r := range routes {
		if r.ProxyURL != nil {
			urls = append(urls, r.ProxyURL.String())
		}
	}
	return s.saveValidURLs(ctx, urls)
}

// SaveRaw insere ou promove URLs brutas de proxy para o status 'valid'.
func (s *PostgresStore) SaveRaw(ctx context.Context, _ time.Duration, rawURLs ...string) (int, error) {
	if s == nil || s.pool == nil || len(rawURLs) == 0 {
		return 0, nil
	}
	urls := make([]string, 0, len(rawURLs))
	for _, raw := range rawURLs {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			urls = append(urls, u.String())
		}
	}
	return s.saveValidURLs(ctx, urls)
}

func (s *PostgresStore) saveValidURLs(ctx context.Context, urls []string) (int, error) {
	if len(urls) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
INSERT INTO proxies (url, status, retry_after_at, claimed_at, last_error, ever_validated, fail_count, updated_at)
SELECT u, 'valid', NULL, NULL, NULL, TRUE, 0, NOW()
FROM unnest($1::text[]) AS u
ON CONFLICT (url) DO UPDATE
SET status = 'valid',
    retry_after_at = NULL,
    claimed_at = NULL,
    last_error = NULL,
    ever_validated = TRUE,
    fail_count = 0,
    updated_at = NOW()
`, urls)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// GetValid retorna todas as rotas com status 'valid'.
func (s *PostgresStore) GetValid(ctx context.Context) ([]proxilite.Route, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT url FROM proxies
WHERE status = 'valid'
ORDER BY updated_at DESC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var routes []proxilite.Route
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			routes = append(routes, proxilite.Route{
				Label:    u.Redacted(),
				ProxyURL: u,
			})
		}
	}
	return routes, rows.Err()
}

// GetDead retorna a lista de URLs registradas com status 'dead'.
func (s *PostgresStore) GetDead(ctx context.Context) ([]string, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT url FROM proxies WHERE status = 'dead'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

// SaveDead marca proxies como mortos. Proxies já comprovados anteriormente (ever_validated=TRUE)
// toleram até provenMaxFails falhas consecutivas em cooldown antes de irem para 'dead' definitivo.
func (s *PostgresStore) SaveDead(ctx context.Context, _ time.Duration, rawURLs ...string) (int, error) {
	if s == nil || s.pool == nil || len(rawURLs) == 0 {
		return 0, nil
	}
	filtered := make([]string, 0, len(rawURLs))
	for _, u := range rawURLs {
		if u != "" {
			filtered = append(filtered, u)
		}
	}
	if len(filtered) == 0 {
		return 0, nil
	}

	retryAt := time.Now().Add(s.provenRetryDelay)
	tag, err := s.pool.Exec(ctx, `
INSERT INTO proxies (url, status, retry_after_at, claimed_at, fail_count, updated_at)
SELECT u, 'dead', NULL, NULL, 1, NOW()
FROM unnest($1::text[]) AS u
ON CONFLICT (url) DO UPDATE
SET fail_count = proxies.fail_count + 1,
    status = CASE
        WHEN proxies.ever_validated AND proxies.fail_count + 1 < $2::int THEN 'exhausted'
        ELSE 'dead'
    END,
    retry_after_at = CASE
        WHEN proxies.ever_validated AND proxies.fail_count + 1 < $2::int THEN $3::timestamptz
        ELSE NULL::timestamptz
    END,
    claimed_at = NULL,
    updated_at = NOW()
`, filtered, s.provenMaxFails, retryAt)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// MarkExhausted move um proxy para o status 'exhausted' com cooldown até retryAfter.
func (s *PostgresStore) MarkExhausted(ctx context.Context, proxyURL string, retryAfter time.Duration) error {
	if s == nil || s.pool == nil || proxyURL == "" {
		return nil
	}
	if retryAfter <= 0 {
		retryAfter = s.exhaustedCooldown
	}
	retryAt := time.Now().Add(retryAfter)
	_, err := s.pool.Exec(ctx, `
INSERT INTO proxies (url, status, retry_after_at, claimed_at, ever_validated, fail_count, updated_at)
VALUES ($1, 'exhausted', $2, NULL, TRUE, 0, NOW())
ON CONFLICT (url) DO UPDATE
SET status = 'exhausted',
    retry_after_at = $2,
    claimed_at = NULL,
    ever_validated = TRUE,
    fail_count = 0,
    updated_at = NOW()
`, proxyURL, retryAt)
	return err
}

// GetExhausted retorna proxies atualmente em cooldown ('exhausted').
func (s *PostgresStore) GetExhausted(ctx context.Context) ([]string, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT url FROM proxies
WHERE status = 'exhausted'
  AND (retry_after_at IS NULL OR retry_after_at > NOW())
ORDER BY updated_at DESC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

// PurgeDeadFromValid é no-op no PostgreSQL porque cada URL tem um único status (PRIMARY KEY).
func (s *PostgresStore) PurgeDeadFromValid(_ context.Context) (int64, error) {
	return 0, nil
}

func (s *PostgresStore) countByStatus(ctx context.Context, status string) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM proxies WHERE status = $1`, status).Scan(&n)
	return n, err
}

func (s *PostgresStore) Count(ctx context.Context) (int64, error) {
	return s.countByStatus(ctx, "valid")
}

func (s *PostgresStore) CountDead(ctx context.Context) (int64, error) {
	return s.countByStatus(ctx, "dead")
}

func (s *PostgresStore) CountExhausted(ctx context.Context) (int64, error) {
	return s.countByStatus(ctx, "exhausted")
}

func (s *PostgresStore) CountCandidates(ctx context.Context) (int64, error) {
	return s.countByStatus(ctx, "candidate")
}

// TryAcquireHarvestLock tenta adquirir o lock distribuído de coleta usando expiração em harvest_locks.
func (s *PostgresStore) TryAcquireHarvestLock(ctx context.Context, owner string, ttl time.Duration) (bool, error) {
	if s == nil || s.pool == nil {
		return false, nil
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	if owner == "" {
		owner = "worker"
	}
	expiresAt := time.Now().Add(ttl)
	tag, err := s.pool.Exec(ctx, `
INSERT INTO harvest_locks (name, owner, expires_at)
VALUES ($1, $2, $3)
ON CONFLICT (name) DO UPDATE
SET owner = EXCLUDED.owner,
    expires_at = EXCLUDED.expires_at
WHERE harvest_locks.expires_at <= NOW()
`, s.lockName, owner, expiresAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// PushCandidates enfileira URLs candidatas inéditas ignorando quaisquer URLs já existentes na tabela.
func (s *PostgresStore) PushCandidates(ctx context.Context, rawURLs ...string) (int64, error) {
	if s == nil || s.pool == nil || len(rawURLs) == 0 {
		return 0, nil
	}

	seen := make(map[string]struct{}, len(rawURLs))
	filtered := make([]string, 0, len(rawURLs))
	for _, raw := range rawURLs {
		if raw == "" {
			continue
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		if u, err := url.Parse(raw); err != nil || u.Host == "" {
			continue
		}
		seen[raw] = struct{}{}
		filtered = append(filtered, raw)
	}
	if len(filtered) == 0 {
		return 0, nil
	}

	const batchSize = 5000
	var totalAdded int64
	for i := 0; i < len(filtered); i += batchSize {
		end := i + batchSize
		if end > len(filtered) {
			end = len(filtered)
		}
		tag, err := s.pool.Exec(ctx, `
INSERT INTO proxies (url, status, updated_at)
SELECT u, 'candidate', NOW()
FROM unnest($1::text[]) AS u
ON CONFLICT (url) DO NOTHING
`, filtered[i:end])
		if err != nil {
			return totalAdded, err
		}
		totalAdded += tag.RowsAffected()
	}
	return totalAdded, nil
}

// PopCandidates reivindica atomicamente até count candidatos usando FOR UPDATE SKIP LOCKED.
func (s *PostgresStore) PopCandidates(ctx context.Context, count int64) ([]string, error) {
	if s == nil || s.pool == nil || count <= 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
WITH picked AS (
	SELECT url FROM proxies
	WHERE status = 'candidate'
	LIMIT $1
	FOR UPDATE SKIP LOCKED
)
UPDATE proxies p
SET status = 'testing',
    claimed_at = NOW(),
    updated_at = NOW()
FROM picked
WHERE p.url = picked.url
RETURNING p.url
`, count)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]string, 0, count)
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

// RequeueExpiredExhausted devolve para 'candidate' todos os proxies 'exhausted' cujo Retry-After
// já venceu, além de resgatar proxies presos em 'testing' de workers que caíram.
func (s *PostgresStore) RequeueExpiredExhausted(ctx context.Context) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, nil
	}
	staleCutoff := time.Now().Add(-s.staleTestingTimeout)
	tag, err := s.pool.Exec(ctx, `
UPDATE proxies
SET status = 'candidate',
    retry_after_at = NULL,
    claimed_at = NULL,
    updated_at = NOW()
WHERE (status = 'exhausted' AND retry_after_at IS NOT NULL AND retry_after_at <= NOW())
   OR (status = 'testing' AND claimed_at IS NOT NULL AND claimed_at <= $1)
`, staleCutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// Close fecha o pool de conexões PostgreSQL.
func (s *PostgresStore) Close() error {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
	return nil
}
