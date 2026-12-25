package store

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pedromol/proxilite"
	"github.com/redis/go-redis/v9"
)

func setupTestStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	mr := miniredis.RunT(t)

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	s := NewWithClient(client, "test:proxies", 12*time.Hour)
	return s, mr
}

func TestStore_SaveAndGetValid(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	ctx := context.Background()

	u1, _ := url.Parse("http://1.1.1.1:8080")
	u2, _ := url.Parse("socks5://2.2.2.2:1080")

	routes := []proxilite.Route{
		{ProxyURL: u1},
		{ProxyURL: u2},
	}

	added, err := s.SaveValid(ctx, routes, 1*time.Hour)
	if err != nil {
		t.Fatalf("unexpected error saving routes: %v", err)
	}
	if added != 2 {
		t.Errorf("expected 2 added, got %d", added)
	}

	valid, err := s.GetValid(ctx)
	if err != nil {
		t.Fatalf("unexpected error getting valid routes: %v", err)
	}
	if len(valid) != 2 {
		t.Fatalf("expected 2 valid routes, got %d", len(valid))
	}

	// Verifica se o Label foi preenchido corretamente com u.Redacted()
	if valid[0].Label == "" || valid[1].Label == "" {
		t.Errorf("expected route.Label to be populated, got empty label")
	}

	count, err := s.Count(ctx)
	if err != nil {
		t.Fatalf("unexpected count error: %v", err)
	}
	if count != 2 {
		t.Errorf("expected count 2, got %d", count)
	}
}

func TestStore_TTLExpirationAndPruning(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	currentTime := time.Now()
	s.nowFunc = func() time.Time {
		return currentTime
	}

	ctx := context.Background()

	// 1. Salva um proxy com TTL de 10 segundos
	added, err := s.SaveRaw(ctx, 10*time.Second, "http://valid.proxy:8080")
	if err != nil || added != 1 {
		t.Fatalf("SaveRaw failed: %v", err)
	}

	// 2. Salva um proxy já expirado (-10s)
	added, err = s.SaveRaw(ctx, -10*time.Second, "http://expired.proxy:8080")
	if err != nil || added != 1 {
		t.Fatalf("SaveRaw expired failed: %v", err)
	}

	// 3. GetValid deve purgar o expirado e retornar apenas o válido
	valid, err := s.GetValid(ctx)
	if err != nil {
		t.Fatalf("GetValid error: %v", err)
	}
	if len(valid) != 1 {
		t.Fatalf("expected 1 valid route after prune, got %d", len(valid))
	}
	if valid[0].ProxyURL.String() != "http://valid.proxy:8080" {
		t.Errorf("expected http://valid.proxy:8080, got %s", valid[0].ProxyURL.String())
	}

	// 4. Avança o relógio em 20 segundos
	currentTime = currentTime.Add(20 * time.Second)

	// Agora o primeiro também expirou
	valid, err = s.GetValid(ctx)
	if err != nil {
		t.Fatalf("GetValid after advance error: %v", err)
	}
	if len(valid) != 0 {
		t.Errorf("expected 0 valid routes after advance, got %d", len(valid))
	}
}

func TestStore_Remove(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	ctx := context.Background()

	_, _ = s.SaveRaw(ctx, 1*time.Hour, "http://remove.me:8080", "http://keep.me:8080")

	if err := s.Remove(ctx, "http://remove.me:8080"); err != nil {
		t.Fatalf("Remove error: %v", err)
	}

	valid, err := s.GetValid(ctx)
	if err != nil {
		t.Fatalf("GetValid error: %v", err)
	}
	if len(valid) != 1 {
		t.Fatalf("expected 1 valid route, got %d", len(valid))
	}
	if valid[0].ProxyURL.String() != "http://keep.me:8080" {
		t.Errorf("expected http://keep.me:8080, got %s", valid[0].ProxyURL.String())
	}
}

func TestStore_SaveAndGetDead(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	ctx := context.Background()

	added, err := s.SaveDead(ctx, 1*time.Hour, "http://dead1.com:8080", "http://dead2.com:8080")
	if err != nil {
		t.Fatalf("unexpected error saving dead proxies: %v", err)
	}
	if added != 2 {
		t.Errorf("expected 2 added, got %d", added)
	}

	deadList, err := s.GetDead(ctx)
	if err != nil {
		t.Fatalf("unexpected error getting dead proxies: %v", err)
	}
	if len(deadList) != 2 {
		t.Fatalf("expected 2 dead proxies, got %d", len(deadList))
	}

	deadCount, err := s.CountDead(ctx)
	if err != nil {
		t.Fatalf("unexpected count dead error: %v", err)
	}
	if deadCount != 2 {
		t.Errorf("expected dead count 2, got %d", deadCount)
	}
}

func TestStore_SaveDead_RemovesFromValidAndIgnoredBySaveValid(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	ctx := context.Background()

	// 1. Salva proxy como válido
	_, err := s.SaveRaw(ctx, 1*time.Hour, "http://alive1.com:8080", "http://to-die.com:8080")
	if err != nil {
		t.Fatalf("unexpected error saving raw: %v", err)
	}

	valid, _ := s.GetValid(ctx)
	if len(valid) != 2 {
		t.Fatalf("expected 2 valid, got %d", len(valid))
	}

	// 2. Marca "to-die" como morto via SaveDead
	_, err = s.SaveDead(ctx, 1*time.Hour, "http://to-die.com:8080")
	if err != nil {
		t.Fatalf("unexpected error saving dead: %v", err)
	}

	// Deve ter sido removido imediatamente de válidos
	valid, _ = s.GetValid(ctx)
	if len(valid) != 1 || valid[0].ProxyURL.String() != "http://alive1.com:8080" {
		t.Fatalf("expected only alive1 in valid, got %v", valid)
	}

	// 3. Tenta reinserir o proxy morto como válido -> deve ser ignorado
	_, err = s.SaveRaw(ctx, 1*time.Hour, "http://to-die.com:8080")
	if err != nil {
		t.Fatalf("unexpected error saving raw: %v", err)
	}
	valid, _ = s.GetValid(ctx)
	if len(valid) != 1 {
		t.Fatalf("expected to-die to be ignored, got %v", valid)
	}

	// 4. Testa PurgeDeadFromValid
	// Força inserção no Redis diretamente para simular legado sujo
	_ = s.client.ZAdd(ctx, s.key, redis.Z{Score: float64(time.Now().Add(1 * time.Hour).Unix()), Member: "http://to-die.com:8080"}).Err()
	purged, err := s.PurgeDeadFromValid(ctx)
	if err != nil {
		t.Fatalf("unexpected error purging dead: %v", err)
	}
	if purged != 1 {
		t.Errorf("expected 1 purged, got %d", purged)
	}
}

func TestStore_MarkExhausted_NotReusedIn12h(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	defer s.Close()

	currentTime := time.Now()
	s.nowFunc = func() time.Time {
		return currentTime
	}

	ctx := context.Background()
	proxy := "http://429.exhausted.com:8080"

	// 1. Salva como válido
	_, err := s.SaveRaw(ctx, 12*time.Hour, proxy)
	if err != nil {
		t.Fatalf("SaveRaw failed: %v", err)
	}

	count, _ := s.Count(ctx)
	if count != 1 {
		t.Fatalf("expected 1 valid proxy, got %d", count)
	}

	// 2. Marca como exausto (recebeu 429)
	err = s.MarkExhausted(ctx, proxy, 12*time.Hour)
	if err != nil {
		t.Fatalf("MarkExhausted failed: %v", err)
	}

	// Não deve mais estar no conjunto de válidos para chat
	count, _ = s.Count(ctx)
	if count != 0 {
		t.Errorf("expected 0 valid proxies after MarkExhausted, got %d", count)
	}

	// Deve estar no conjunto de exaustos
	exhaustedCount, err := s.CountExhausted(ctx)
	if err != nil || exhaustedCount != 1 {
		t.Errorf("expected 1 exhausted proxy, got %d (err: %v)", exhaustedCount, err)
	}

	isExhausted, err := s.IsExhausted(ctx, proxy)
	if err != nil || !isExhausted {
		t.Errorf("expected IsExhausted=true, got %v (err: %v)", isExhausted, err)
	}

	// 3. Tenta reinserir o proxy exausto via SaveRaw ou SaveValid (ex: harvester coletando da internet)
	added, err := s.SaveRaw(ctx, 12*time.Hour, proxy)
	if err != nil {
		t.Fatalf("SaveRaw error: %v", err)
	}
	if added != 0 {
		t.Errorf("SaveRaw should ignore exhausted proxy, but added %d", added)
	}

	u, _ := url.Parse(proxy)
	added, err = s.SaveValid(ctx, []proxilite.Route{{ProxyURL: u}}, 12*time.Hour)
	if err != nil {
		t.Fatalf("SaveValid error: %v", err)
	}
	if added != 0 {
		t.Errorf("SaveValid should ignore exhausted proxy, but added %d", added)
	}

	// 4. Avança o tempo em 12 horas + 1 segundo
	currentTime = currentTime.Add(12*time.Hour + 1*time.Second)

	// Agora o cooldown expirou
	isExhausted, err = s.IsExhausted(ctx, proxy)
	if err != nil || isExhausted {
		t.Errorf("expected IsExhausted=false after 12h, got %v", isExhausted)
	}

	// Pode ser reinserido novamente
	added, err = s.SaveRaw(ctx, 12*time.Hour, proxy)
	if err != nil || added != 1 {
		t.Errorf("expected to re-add proxy after 12h, added=%d, err=%v", added, err)
	}
}

func TestStore_NilSafe(t *testing.T) {
	var s *Store
	ctx := context.Background()

	added, err := s.SaveValid(ctx, nil, 0)
	if err != nil || added != 0 {
		t.Errorf("SaveValid on nil Store failed: added=%d, err=%v", added, err)
	}

	valid, err := s.GetValid(ctx)
	if err != nil || valid != nil {
		t.Errorf("GetValid on nil Store failed: valid=%v, err=%v", valid, err)
	}

	if err := s.Remove(ctx, "http://test:8080"); err != nil {
		t.Errorf("Remove on nil Store failed: %v", err)
	}

	count, err := s.Count(ctx)
	if err != nil || count != 0 {
		t.Errorf("Count on nil Store failed: count=%d, err=%v", count, err)
	}

	if err := s.MarkExhausted(ctx, "http://test:8080", 0); err != nil {
		t.Errorf("MarkExhausted on nil Store failed: %v", err)
	}

	if isEx, err := s.IsExhausted(ctx, "http://test:8080"); err != nil || isEx {
		t.Errorf("IsExhausted on nil Store should be false, got %v, err=%v", isEx, err)
	}

	if s.Key() != "" {
		t.Errorf("Key on nil Store should be empty")
	}
	if ok, err := s.TryAcquireHarvestLock(ctx, "w1", time.Minute); err != nil || ok {
		t.Errorf("TryAcquireHarvestLock on nil Store should be false, got %v, err=%v", ok, err)
	}
	if n, err := s.PushCandidates(ctx, "http://1.1.1.1:80"); err != nil || n != 0 {
		t.Errorf("PushCandidates on nil Store failed: n=%d, err=%v", n, err)
	}
	if vals, err := s.PopCandidates(ctx, 5); err != nil || vals != nil {
		t.Errorf("PopCandidates on nil Store failed: vals=%v, err=%v", vals, err)
	}
	if c, err := s.CountCandidates(ctx); err != nil || c != 0 {
		t.Errorf("CountCandidates on nil Store failed: c=%d, err=%v", c, err)
	}

	if err := s.Close(); err != nil {
		t.Errorf("Close on nil Store failed: %v", err)
	}
}

func TestStore_CandidateQueueAndHarvestLock(t *testing.T) {
	s, mr := setupTestStore(t)
	defer mr.Close()
	ctx := context.Background()

	// 1. Lock efêmero SET NX EX: apenas o primeiro worker vence
	ok1, err := s.TryAcquireHarvestLock(ctx, "worker-1", 30*time.Second)
	if err != nil || !ok1 {
		t.Fatalf("worker-1 deveria adquirir o lock, ok=%v err=%v", ok1, err)
	}
	ok2, err := s.TryAcquireHarvestLock(ctx, "worker-2", 30*time.Second)
	if err != nil || ok2 {
		t.Fatalf("worker-2 não deveria adquirir o lock ativo, ok=%v err=%v", ok2, err)
	}

	// Após expirar TTL, outro worker pode assumir
	mr.FastForward(31 * time.Second)
	ok3, err := s.TryAcquireHarvestLock(ctx, "worker-2", 30*time.Second)
	if err != nil || !ok3 {
		t.Fatalf("worker-2 deveria adquirir o lock após TTL, ok=%v err=%v", ok3, err)
	}

	// 2. PushCandidates filtra valid, dead e exhausted, além de deduplicar
	_, _ = s.SaveRaw(ctx, time.Hour, "http://valid:8080")
	_, _ = s.SaveDead(ctx, time.Hour, "http://dead:8080")
	_ = s.MarkExhausted(ctx, "http://exhausted:8080", time.Hour)

	added, err := s.PushCandidates(ctx,
		"http://valid:8080",
		"http://dead:8080",
		"http://exhausted:8080",
		"http://new1:8080",
		"http://new2:8080",
		"http://new1:8080",
	)
	if err != nil {
		t.Fatalf("PushCandidates falhou: %v", err)
	}
	if added != 2 {
		t.Fatalf("esperava 2 novos candidatos, obteve %d", added)
	}

	cnt, err := s.CountCandidates(ctx)
	if err != nil || cnt != 2 {
		t.Fatalf("esperava CountCandidates=2, obteve %d (err=%v)", cnt, err)
	}

	// 3. PopCandidates remove atomicamente
	popped1, err := s.PopCandidates(ctx, 1)
	if err != nil || len(popped1) != 1 {
		t.Fatalf("esperava 1 candidato no pop, obteve %v (err=%v)", popped1, err)
	}
	popped2, err := s.PopCandidates(ctx, 5)
	if err != nil || len(popped2) != 1 {
		t.Fatalf("esperava 1 candidato restante no pop, obteve %v (err=%v)", popped2, err)
	}
	if popped1[0] == popped2[0] {
		t.Fatalf("pop duplicado: %s", popped1[0])
	}
	popped3, err := s.PopCandidates(ctx, 1)
	if err != nil || len(popped3) != 0 {
		t.Fatalf("fila deveria estar vazia, obteve %v (err=%v)", popped3, err)
	}
}
