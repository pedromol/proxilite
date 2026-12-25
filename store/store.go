package store

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/pedromol/proxilite"
	"github.com/redis/go-redis/v9"
)

// DefaultKey é o nome padrão do Sorted Set no Redis para proxies válidos.
const DefaultKey = "proxilite:proxies"

// DefaultDeadKey é o nome padrão do Sorted Set no Redis para proxies descartados (blacklist).
const DefaultDeadKey = "proxilite:dead_proxies"

// DefaultExhaustedKey é o nome padrão do Sorted Set no Redis para proxies com quota esgotada.
const DefaultExhaustedKey = "proxilite:exhausted_proxies"

// DefaultTTL é a duração mediana de retenção de um proxy validado, descartado ou exausto (12 horas).
const DefaultTTL = 12 * time.Hour

var _ proxilite.Store = (*Store)(nil)

// Store gerencia a persistência de proxies no Redis com expiração por score (Sorted Set).
type Store struct {
	client       *redis.Client
	key          string
	deadKey      string
	exhaustedKey string
	defaultTTL   time.Duration
	nowFunc      func() time.Time
}

func (s *Store) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

// Config contém as opções de conexão do Redis.
type Config struct {
	Addr         string
	URL          string
	Password     string
	DB           int
	Key          string
	DeadKey      string
	ExhaustedKey string
	TTL          time.Duration
}

// New conecta ao Redis e valida a conexão com PING. Se nem Addr nem URL forem informados, retorna nil sem erro.
func New(cfg Config) (*Store, error) {
	if cfg.Addr == "" && cfg.URL == "" {
		return nil, nil
	}

	key := cfg.Key
	if key == "" {
		key = DefaultKey
	}

	deadKey := cfg.DeadKey
	if deadKey == "" {
		deadKey = DefaultDeadKey
	}

	exhaustedKey := cfg.ExhaustedKey
	if exhaustedKey == "" {
		exhaustedKey = DefaultExhaustedKey
	}

	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}

	var opts *redis.Options
	if cfg.URL != "" {
		var err error
		opts, err = redis.ParseURL(cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("URL do Redis inválida %q: %w", cfg.URL, err)
		}
	} else {
		opts = &redis.Options{
			Addr:     cfg.Addr,
			Password: cfg.Password,
			DB:       cfg.DB,
		}
	}

	rdb := redis.NewClient(opts)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("falha ao conectar no Redis (%s): %w", opts.Addr, err)
	}

	return &Store{
		client:       rdb,
		key:          key,
		deadKey:      deadKey,
		exhaustedKey: exhaustedKey,
		defaultTTL:   ttl,
	}, nil
}

// NewWithClient cria uma instância Store a partir de um redis.Client existente (usado em testes).
func NewWithClient(client *redis.Client, key string, ttl time.Duration) *Store {
	return NewWithClientAndDeadKey(client, key, DefaultDeadKey, ttl)
}

// NewWithClientAndDeadKey cria uma instância Store customizando key e deadKey (usado em testes).
func NewWithClientAndDeadKey(client *redis.Client, key, deadKey string, ttl time.Duration) *Store {
	if key == "" {
		key = DefaultKey
	}
	if deadKey == "" {
		deadKey = DefaultDeadKey
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Store{
		client:       client,
		key:          key,
		deadKey:      deadKey,
		exhaustedKey: DefaultExhaustedKey,
		defaultTTL:   ttl,
	}
}

// SaveValid insere ou atualiza rotas de proxy no Sorted Set do Redis com score de expiração (ZADD).
// Ignora rotas que estejam registradas como mortas (deadKey) ou exaustas com cooldown ativo (< 12h).
func (s *Store) SaveValid(ctx context.Context, routes []proxilite.Route, ttl time.Duration) (int, error) {
	if s == nil || s.client == nil || len(routes) == 0 {
		return 0, nil
	}

	if ttl == 0 {
		ttl = s.defaultTTL
	}
	expiresAt := float64(s.now().Add(ttl).Unix())

	deadMap := s.getDeadSet(ctx)
	exhaustedMap := s.getExhaustedSet(ctx)

	members := make([]redis.Z, 0, len(routes))
	for _, r := range routes {
		if r.ProxyURL != nil {
			str := r.ProxyURL.String()
			if deadMap[str] || exhaustedMap[str] {
				continue
			}
			members = append(members, redis.Z{
				Score:  expiresAt,
				Member: str,
			})
		}
	}
	if len(members) == 0 {
		return 0, nil
	}

	added, err := s.client.ZAdd(ctx, s.key, members...).Result()
	if err != nil {
		return 0, fmt.Errorf("erro no ZAdd (%s): %w", s.key, err)
	}
	return int(added), nil
}

// SaveRaw insere ou atualiza uma ou mais URLs de proxy brutas no Sorted Set do Redis.
// Ignora URLs que estejam registradas como mortas (deadKey) ou exaustas com cooldown ativo (< 12h).
func (s *Store) SaveRaw(ctx context.Context, ttl time.Duration, rawURLs ...string) (int, error) {
	if s == nil || s.client == nil || len(rawURLs) == 0 {
		return 0, nil
	}

	if ttl == 0 {
		ttl = s.defaultTTL
	}
	expiresAt := float64(s.now().Add(ttl).Unix())

	deadMap := s.getDeadSet(ctx)
	exhaustedMap := s.getExhaustedSet(ctx)

	members := make([]redis.Z, 0, len(rawURLs))
	for _, raw := range rawURLs {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			str := u.String()
			if deadMap[str] || exhaustedMap[str] {
				continue
			}
			members = append(members, redis.Z{
				Score:  expiresAt,
				Member: str,
			})
		}
	}
	if len(members) == 0 {
		return 0, nil
	}

	added, err := s.client.ZAdd(ctx, s.key, members...).Result()
	if err != nil {
		return 0, fmt.Errorf("erro no ZAdd raw (%s): %w", s.key, err)
	}
	return int(added), nil
}

func (s *Store) pruneExpired(ctx context.Context, now int64, zkey string) {
	expired, err := s.client.ZRangeByScore(ctx, zkey, &redis.ZRangeBy{
		Min: "-inf",
		Max: fmt.Sprintf("(%d", now),
	}).Result()
	if err == nil && len(expired) > 0 {
		members := make([]interface{}, len(expired))
		for i, m := range expired {
			members[i] = m
		}
		_ = s.client.ZRem(ctx, zkey, members...).Err()
	}
}

// SaveDead insere ou atualiza URLs de proxies descartados (mortos permanentemente) no Sorted Set de blacklist com score de expiração
// e remove atômica e imediatamente essas URLs do conjunto de proxies válidos (s.key).
func (s *Store) SaveDead(ctx context.Context, ttl time.Duration, rawURLs ...string) (int, error) {
	if s == nil || s.client == nil || len(rawURLs) == 0 {
		return 0, nil
	}

	if ttl == 0 {
		ttl = s.defaultTTL
	}
	expiresAt := float64(s.now().Add(ttl).Unix())

	members := make([]redis.Z, 0, len(rawURLs))
	remMembers := make([]interface{}, 0, len(rawURLs))
	for _, raw := range rawURLs {
		if raw != "" {
			members = append(members, redis.Z{
				Score:  expiresAt,
				Member: raw,
			})
			remMembers = append(remMembers, raw)
		}
	}
	if len(members) == 0 {
		return 0, nil
	}

	pipe := s.client.Pipeline()
	pipe.ZAdd(ctx, s.deadKey, members...)
	pipe.ZRem(ctx, s.key, remMembers...)
	cmds, err := pipe.Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("erro no pipeline SaveDead (%s): %w", s.deadKey, err)
	}
	if zaddCmd, ok := cmds[0].(*redis.IntCmd); ok {
		return int(zaddCmd.Val()), nil
	}
	return len(members), nil
}

func (s *Store) getDeadSet(ctx context.Context) map[string]bool {
	dead, err := s.GetDead(ctx)
	if err != nil || len(dead) == 0 {
		return map[string]bool{}
	}
	m := make(map[string]bool, len(dead))
	for _, p := range dead {
		m[p] = true
	}
	return m
}

// PurgeDeadFromValid remove de s.key (proxies válidos) todos os proxies que estão registrados na blacklist (s.deadKey).
func (s *Store) PurgeDeadFromValid(ctx context.Context) (int64, error) {
	if s == nil || s.client == nil {
		return 0, nil
	}
	dead, err := s.GetDead(ctx)
	if err != nil || len(dead) == 0 {
		return 0, nil
	}
	members := make([]interface{}, len(dead))
	for i, m := range dead {
		members[i] = m
	}
	var totalRemoved int64
	for i := 0; i < len(members); i += 500 {
		end := i + 500
		if end > len(members) {
			end = len(members)
		}
		rem, err := s.client.ZRem(ctx, s.key, members[i:end]...).Result()
		if err == nil {
			totalRemoved += rem
		}
	}
	return totalRemoved, nil
}

// GetDead purga os proxies descartados que já expiraram e retorna a lista de todos os proxies mortos ativos na blacklist.
func (s *Store) GetDead(ctx context.Context) ([]string, error) {
	if s == nil || s.client == nil {
		return nil, nil
	}

	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.deadKey)

	members, err := s.client.ZRangeByScore(ctx, s.deadKey, &redis.ZRangeBy{
		Min: fmt.Sprintf("%d", now),
		Max: "+inf",
	}).Result()
	if err != nil {
		return nil, fmt.Errorf("erro no ZRangeByScore dead (%s): %w", s.deadKey, err)
	}

	return members, nil
}

// CountDead purga os expirados e retorna a quantidade de proxies mortos na blacklist.
func (s *Store) CountDead(ctx context.Context) (int64, error) {
	if s == nil || s.client == nil {
		return 0, nil
	}
	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.deadKey)
	return s.client.ZCount(ctx, s.deadKey, fmt.Sprintf("%d", now), "+inf").Result()
}

// MarkExhausted remove o proxy do conjunto de válidos (s.key) e o adiciona ao conjunto de exaustos
// (s.exhaustedKey) com score de expiração (padrão 12h). Não apaga o proxy do Godis, garantindo
// que não seja reutilizado para chat nas próximas 12h, mas permitindo reaproveitamento como scraper.
func (s *Store) MarkExhausted(ctx context.Context, proxyURL string, ttl time.Duration) error {
	if s == nil || s.client == nil || proxyURL == "" {
		return nil
	}

	if ttl == 0 {
		ttl = s.defaultTTL
	}
	expiresAt := float64(s.now().Add(ttl).Unix())

	// Remove atomicamente do set de válidos para chat
	_ = s.client.ZRem(ctx, s.key, proxyURL).Err()

	// Adiciona ao set de exaustos com cooldown de 12 horas
	err := s.client.ZAdd(ctx, s.exhaustedKey, redis.Z{
		Score:  expiresAt,
		Member: proxyURL,
	}).Err()
	if err != nil {
		return fmt.Errorf("erro no ZAdd exhausted (%s): %w", s.exhaustedKey, err)
	}

	return nil
}

// IsExhausted verifica se um proxy está registrado no conjunto de exaustos com cooldown ativo.
func (s *Store) IsExhausted(ctx context.Context, proxyURL string) (bool, error) {
	if s == nil || s.client == nil || proxyURL == "" {
		return false, nil
	}

	now := s.now().Unix()
	score, err := s.client.ZScore(ctx, s.exhaustedKey, proxyURL).Result()
	if err != nil {
		if err == redis.Nil {
			return false, nil
		}
		return false, err
	}

	return score >= float64(now), nil
}

func (s *Store) getExhaustedSet(ctx context.Context) map[string]bool {
	exhausted, err := s.GetExhausted(ctx)
	if err != nil || len(exhausted) == 0 {
		return map[string]bool{}
	}
	m := make(map[string]bool, len(exhausted))
	for _, p := range exhausted {
		m[p] = true
	}
	return m
}

// GetExhausted purga proxies exaustos expirados e retorna a lista de proxies exaustos ativos.
func (s *Store) GetExhausted(ctx context.Context) ([]string, error) {
	if s == nil || s.client == nil {
		return nil, nil
	}

	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.exhaustedKey)

	members, err := s.client.ZRangeByScore(ctx, s.exhaustedKey, &redis.ZRangeBy{
		Min: fmt.Sprintf("%d", now),
		Max: "+inf",
	}).Result()
	if err != nil {
		return nil, fmt.Errorf("erro no ZRangeByScore exhausted (%s): %w", s.exhaustedKey, err)
	}

	return members, nil
}

// CountExhausted purga os expirados e retorna a quantidade de proxies exaustos ativos.
func (s *Store) CountExhausted(ctx context.Context) (int64, error) {
	if s == nil || s.client == nil {
		return 0, nil
	}
	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.exhaustedKey)
	return s.client.ZCount(ctx, s.exhaustedKey, fmt.Sprintf("%d", now), "+inf").Result()
}

// ExhaustedKey retorna o nome da chave Redis utilizada para os proxies exaustos (429).
func (s *Store) ExhaustedKey() string {
	if s == nil {
		return ""
	}
	return s.exhaustedKey
}

// GetValid purga proxies que já expiraram e retorna todas as rotas válidas (score >= now).
// Exclui e purga atomicamente qualquer proxy presente na blacklist de descartados (deadKey) ou exaustos (exhaustedKey).
// Popula o Label de cada rota com u.Redacted().
func (s *Store) GetValid(ctx context.Context) ([]proxilite.Route, error) {
	if s == nil || s.client == nil {
		return nil, nil
	}

	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.key)

	// Retorna proxies ativos: [now, +inf]
	members, err := s.client.ZRangeByScore(ctx, s.key, &redis.ZRangeBy{
		Min: fmt.Sprintf("%d", now),
		Max: "+inf",
	}).Result()
	if err != nil {
		return nil, fmt.Errorf("erro no ZRangeByScore (%s): %w", s.key, err)
	}

	deadMap := s.getDeadSet(ctx)
	exhaustedMap := s.getExhaustedSet(ctx)

	var toPurge []interface{}
	routes := make([]proxilite.Route, 0, len(members))
	for _, m := range members {
		if deadMap[m] || exhaustedMap[m] {
			toPurge = append(toPurge, m)
			continue
		}
		u, err := url.Parse(m)
		if err == nil && u.Host != "" {
			routes = append(routes, proxilite.Route{
				Label:    u.Redacted(),
				ProxyURL: u,
			})
		}
	}

	if len(toPurge) > 0 {
		_ = s.client.ZRem(ctx, s.key, toPurge...).Err()
	}

	return routes, nil
}

// Remove remove uma URL de proxy do Sorted Set do Redis (ZREM).
func (s *Store) Remove(ctx context.Context, proxyURL string) error {
	if s == nil || s.client == nil || proxyURL == "" {
		return nil
	}
	return s.client.ZRem(ctx, s.key, proxyURL).Err()
}

// Count purga os expirados e retorna a quantidade de proxies ativos no Redis.
func (s *Store) Count(ctx context.Context) (int64, error) {
	if s == nil || s.client == nil {
		return 0, nil
	}
	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.key)
	return s.client.ZCount(ctx, s.key, fmt.Sprintf("%d", now), "+inf").Result()
}

// DeadKey retorna o nome da chave Redis utilizada para a blacklist de descartados.
func (s *Store) DeadKey() string {
	if s == nil {
		return ""
	}
	return s.deadKey
}

// Key retorna o nome da chave Redis utilizada.
func (s *Store) Key() string {
	if s == nil {
		return ""
	}
	return s.key
}

// CandidatesKey retorna a chave do SET Redis usado como fila compartilhada de candidatos.
func (s *Store) CandidatesKey() string {
	if s == nil {
		return ""
	}
	return s.key + ":candidates"
}

// HarvestLockKey retorna a chave do lock efêmero usado para coordenar coleta entre múltiplos workers.
func (s *Store) HarvestLockKey() string {
	if s == nil {
		return ""
	}
	return s.key + ":harvest:lock"
}

// TryAcquireHarvestLock tenta adquirir o lock efêmero de coleta (SET NX EX).
// Retorna true apenas para o worker que venceu a corrida neste ciclo.
func (s *Store) TryAcquireHarvestLock(ctx context.Context, owner string, ttl time.Duration) (bool, error) {
	if s == nil || s.client == nil {
		return false, nil
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	if owner == "" {
		owner = "worker"
	}
	return s.client.SetNX(ctx, s.HarvestLockKey(), owner, ttl).Result()
}

// PushCandidates enfileira URLs candidatas inéditas no SET Redis de candidatos,
// filtrando proxies já registrados como válidos, mortos ou exaustos.
func (s *Store) PushCandidates(ctx context.Context, rawURLs ...string) (int64, error) {
	if s == nil || s.client == nil || len(rawURLs) == 0 {
		return 0, nil
	}
	deadSet := s.getDeadSet(ctx)
	exhaustedSet := s.getExhaustedSet(ctx)

	now := s.now().Unix()
	s.pruneExpired(ctx, now, s.key)
	validMembers, _ := s.client.ZRangeByScore(ctx, s.key, &redis.ZRangeBy{
		Min: fmt.Sprintf("%d", now),
		Max: "+inf",
	}).Result()
	validSet := make(map[string]bool, len(validMembers))
	for _, m := range validMembers {
		validSet[m] = true
	}

	seen := make(map[string]bool, len(rawURLs))
	filtered := make([]any, 0, len(rawURLs))
	for _, raw := range rawURLs {
		if raw == "" || seen[raw] || deadSet[raw] || exhaustedSet[raw] || validSet[raw] {
			continue
		}
		if _, err := url.Parse(raw); err != nil {
			continue
		}
		seen[raw] = true
		filtered = append(filtered, raw)
	}
	if len(filtered) == 0 {
		return 0, nil
	}

	const batchSize = 500
	var totalAdded int64
	candKey := s.CandidatesKey()
	for i := 0; i < len(filtered); i += batchSize {
		end := i + batchSize
		if end > len(filtered) {
			end = len(filtered)
		}
		n, err := s.client.SAdd(ctx, candKey, filtered[i:end]...).Result()
		if err != nil {
			return totalAdded, err
		}
		totalAdded += n
	}
	return totalAdded, nil
}

// PopCandidates remove e retorna atomicamente até count candidatos do SET Redis (SPOP).
// Faz fallback para SPOP unitário caso o servidor Redis/godis não suporte SPOP com argumento count.
func (s *Store) PopCandidates(ctx context.Context, count int64) ([]string, error) {
	if s == nil || s.client == nil || count <= 0 {
		return nil, nil
	}
	candKey := s.CandidatesKey()
	if count == 1 {
		v, err := s.client.SPop(ctx, candKey).Result()
		if err == redis.Nil {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return []string{v}, nil
	}

	vals, err := s.client.SPopN(ctx, candKey, count).Result()
	if err == nil {
		return vals, nil
	}
	if err == redis.Nil {
		return nil, nil
	}

	// Fallback para servidores compatíveis que só implementam SPOP <key> sem count.
	out := make([]string, 0, count)
	for i := int64(0); i < count; i++ {
		v, popErr := s.client.SPop(ctx, candKey).Result()
		if popErr == redis.Nil {
			break
		}
		if popErr != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, popErr
		}
		out = append(out, v)
	}
	return out, nil
}

// CountCandidates retorna a quantidade atual de candidatos aguardando validação no Redis.
func (s *Store) CountCandidates(ctx context.Context) (int64, error) {
	if s == nil || s.client == nil {
		return 0, nil
	}
	return s.client.SCard(ctx, s.CandidatesKey()).Result()
}

// RequeueExpiredExhausted é no-op no backend Redis (proxies exaustos expiram automaticamente por score).
func (s *Store) RequeueExpiredExhausted(_ context.Context) (int64, error) {
	return 0, nil
}

// Close fecha a conexão com o Redis.
func (s *Store) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}
