package worker

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pedromol/proxilite"
	"github.com/pedromol/proxilite/store"
)

// CollectFunc busca URLs brutas de proxies candidatos a partir de fontes externas.
type CollectFunc func(ctx context.Context) ([]string, error)

// Config configura o comportamento de um Worker distribuído de coleta e validação.
type Config struct {
	WorkerID          string
	Concurrency       int
	CoordTick         time.Duration
	EmptyPopDelay     time.Duration
	MinQueueTarget    int64
	ClaimBatchSize    int64
	HarvestLockTTL    time.Duration
	ValidTTL          time.Duration
	ExhaustedCooldown time.Duration
	Hooks             *proxilite.Hooks
	Logger            func(format string, args ...any)
}

// Worker coordena a coleta distribuída de candidatos via lock no Store (Postgres ou Redis)
// e valida candidatos em paralelo puxando lotes da fila compartilhada.
type Worker struct {
	cfg       Config
	store     store.ProxyStore
	probe     proxilite.ProbeFunc
	collectFn CollectFunc
}

// New cria uma nova instância de Worker para execução horizontal em múltiplas réplicas.
func New(cfg Config, st store.ProxyStore, probe proxilite.ProbeFunc, collectFn CollectFunc) *Worker {
	if cfg.WorkerID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "worker"
		}
		cfg.WorkerID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 20
	}
	if cfg.CoordTick <= 0 {
		cfg.CoordTick = 15 * time.Second
	}
	if cfg.EmptyPopDelay <= 0 {
		cfg.EmptyPopDelay = 2 * time.Second
	}
	if cfg.MinQueueTarget <= 0 {
		cfg.MinQueueTarget = 500
	}
	if cfg.ClaimBatchSize <= 0 {
		cfg.ClaimBatchSize = 50
	}
	if cfg.HarvestLockTTL <= 0 {
		cfg.HarvestLockTTL = time.Minute
	}
	if cfg.ValidTTL <= 0 {
		cfg.ValidTTL = store.DefaultTTL
	}
	if cfg.ExhaustedCooldown <= 0 {
		cfg.ExhaustedCooldown = store.DefaultTTL
	}
	return &Worker{
		cfg:       cfg,
		store:     st,
		probe:     probe,
		collectFn: collectFn,
	}
}

// DefaultCollectCandidates consulta todos os provedores informados (ou proxilite.DefaultProviders() se vazio)
// em paralelo usando o http.Client fornecido e retorna as URLs brutas deduplicadas.
func DefaultCollectCandidates(cl *http.Client, providers ...proxilite.Provider) CollectFunc {
	return func(ctx context.Context) ([]string, error) {
		list := providers
		if len(list) == 0 {
			list = proxilite.DefaultProviders()
		}
		fetchCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()

		var (
			mu   sync.Mutex
			wg   sync.WaitGroup
			seen = make(map[string]bool)
			urls []string
		)

		sem := make(chan struct{}, 6)
		for _, prov := range list {
			p := prov
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-fetchCtx.Done():
					return
				}
				defer func() { <-sem }()

				entries, err := p.Fetch(fetchCtx, cl)
				if err != nil || len(entries) == 0 {
					return
				}
				mu.Lock()
				for _, e := range entries {
					if e.Proxy != "" && !seen[e.Proxy] {
						seen[e.Proxy] = true
						urls = append(urls, e.Proxy)
					}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		if len(urls) == 0 {
			return nil, fmt.Errorf("nenhum candidato coletado dos %d provedores", len(list))
		}
		return urls, nil
	}
}

// Run inicia o loop de coordenação (lock distribuído + requeue) e N goroutines paralelas
// de validação até ctx ser cancelado.
func (w *Worker) Run(ctx context.Context) {
	if w.store == nil {
		return
	}

	w.logf("worker iniciado id=%s concurrency=%d queue_min=%d", w.cfg.WorkerID, w.cfg.Concurrency, w.cfg.MinQueueTarget)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.runCoordinatorLoop(ctx)
	}()

	candCh := make(chan string, w.cfg.Concurrency*2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(candCh)
		w.runBatchFeederLoop(ctx, candCh)
	}()

	for i := 0; i < w.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runTesterLoop(ctx, candCh)
		}()
	}

	wg.Wait()
}

func (w *Worker) runCoordinatorLoop(ctx context.Context) {
	initialDelay := time.Duration(0)
	if w.cfg.CoordTick >= time.Second {
		initialDelay = time.Duration(rand.Intn(2000)) * time.Millisecond
	}
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			w.tryCoordinateOnce(ctx)
			jitter := time.Duration(0)
			if w.cfg.CoordTick >= time.Second {
				jitter = time.Duration(rand.Intn(3000)) * time.Millisecond
			}
			timer.Reset(w.cfg.CoordTick + jitter)
		}
	}
}

func (w *Worker) tryCoordinateOnce(ctx context.Context) {
	if w.store == nil || w.collectFn == nil {
		return
	}
	if requeued, err := w.store.RequeueExpiredExhausted(ctx); err == nil && requeued > 0 {
		w.logf("%d proxies exaustos/travados devolvidos para fila de validação", requeued)
	}
	pending, err := w.store.CountCandidates(ctx)
	if err != nil {
		w.warnf("erro ao consultar fila de candidatos: %v", err)
		return
	}
	if pending >= w.cfg.MinQueueTarget {
		return
	}

	acquired, err := w.store.TryAcquireHarvestLock(ctx, w.cfg.WorkerID, w.cfg.HarvestLockTTL)
	if err != nil || !acquired {
		return
	}

	w.logf("worker %s assumiu coleta (fila=%d < %d)", w.cfg.WorkerID, pending, w.cfg.MinQueueTarget)
	urls, err := w.collectFn(ctx)
	if err != nil {
		w.warnf("falha na coleta de candidatos: %v", err)
		return
	}

	added, pushErr := w.store.PushCandidates(ctx, urls...)
	if pushErr != nil {
		w.warnf("falha ao enfileirar candidatos: %v", pushErr)
		return
	}
	if w.cfg.Hooks != nil && w.cfg.Hooks.OnCollected != nil && added > 0 {
		w.cfg.Hooks.OnCollected(int(added))
	}
	w.logf("coleta concluída: %d baixados, +%d novos na fila", len(urls), added)
}

func (w *Worker) runBatchFeederLoop(ctx context.Context, candCh chan<- string) {
	for {
		if ctx.Err() != nil {
			return
		}
		popped, err := w.store.PopCandidates(ctx, w.cfg.ClaimBatchSize)
		if err != nil || len(popped) == 0 {
			timer := time.NewTimer(w.cfg.EmptyPopDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		for _, c := range popped {
			select {
			case candCh <- c:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (w *Worker) runTesterLoop(ctx context.Context, candCh <-chan string) {
	for {
		select {
		case <-ctx.Done():
			return
		case candidate, ok := <-candCh:
			if !ok {
				return
			}
			w.validateOne(ctx, candidate)
		}
	}
}

func (w *Worker) validateOne(ctx context.Context, candidate string) {
	if w.probe == nil {
		return
	}
	alive, quotaExhausted, err := w.probe(ctx, candidate)
	if alive {
		if r, ok := proxilite.ParseRoute(candidate); ok {
			if _, sErr := w.store.SaveValid(ctx, []proxilite.Route{r}, w.cfg.ValidTTL); sErr != nil {
				w.warnf("erro ao salvar proxy válido %s: %v", r.Label, sErr)
			}
			if w.cfg.Hooks != nil && w.cfg.Hooks.OnValidatedOK != nil {
				w.cfg.Hooks.OnValidatedOK(candidate)
			}
		}
		return
	}
	if quotaExhausted {
		if mErr := w.store.MarkExhausted(ctx, candidate, w.cfg.ExhaustedCooldown); mErr != nil {
			w.warnf("erro ao marcar proxy exausto %s: %v", candidate, mErr)
		}
		if w.cfg.Hooks != nil && w.cfg.Hooks.OnDiscarded != nil {
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			w.cfg.Hooks.OnDiscarded(candidate, errMsg, 429, true)
		}
		return
	}

	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	if _, dErr := w.store.SaveDead(ctx, w.cfg.ValidTTL, candidate); dErr != nil {
		w.warnf("erro ao salvar proxy morto %s: %v", candidate, dErr)
	}
	if w.cfg.Hooks != nil && w.cfg.Hooks.OnDiscarded != nil {
		w.cfg.Hooks.OnDiscarded(candidate, errMsg, 0, false)
	}
}

func (w *Worker) logf(format string, args ...any) {
	if w.cfg.Logger != nil {
		w.cfg.Logger(format, args...)
	} else if w.cfg.Hooks != nil && w.cfg.Hooks.OnDebug != nil {
		w.cfg.Hooks.OnDebug(format, args...)
	}
}

func (w *Worker) warnf(format string, args ...any) {
	if w.cfg.Hooks != nil && w.cfg.Hooks.OnWarn != nil {
		w.cfg.Hooks.OnWarn(format, args...)
	} else if w.cfg.Logger != nil {
		w.cfg.Logger("WARN: "+format, args...)
	}
}
