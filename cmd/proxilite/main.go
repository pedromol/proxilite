package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pedromol/proxilite"
	"github.com/pedromol/proxilite/server"
	"github.com/pedromol/proxilite/store"
	"github.com/pedromol/proxilite/tor"
	"github.com/pedromol/proxilite/validator"
	"github.com/pedromol/proxilite/worker"
	"golang.org/x/net/proxy"
)

func main() {
	httpAddr := flag.String("http-addr", envOr("PROXILITE_HTTP_ADDR", ":8080"), "Endereço do proxy HTTP/HTTPS CONNECT (vazio desabilita)")
	socksAddr := flag.String("socks-addr", envOr("PROXILITE_SOCKS_ADDR", ":1080"), "Endereço do proxy SOCKS5 (vazio desabilita)")
	adminAddr := flag.String("admin-addr", envOr("PROXILITE_ADMIN_ADDR", ":8081"), "Endereço da API admin /health /status /proxies /rotate (vazio desabilita)")
	role := flag.String("role", envOr("PROXILITE_ROLE", "all"), "Papel do daemon: all, proxy ou worker")
	modeStr := flag.String("mode", envOr("PROXILITE_MODE", "pool"), "Modo de roteamento: pool, tor ou hybrid")
	chainViaTor := flag.Bool("chain-via-tor", envBool("PROXILITE_CHAIN_VIA_TOR", false), "Encadeia conexões Tor -> Proxy ao discar proxies upstream")
	cooldown := flag.Duration("cooldown", envDuration("PROXILITE_COOLDOWN", server.DefaultCooldown), "Cooldown temporário de proxies com falha (0 = morte permanente)")
	storeSyncInterval := flag.Duration("store-sync-interval", envDuration("PROXILITE_STORE_SYNC_INTERVAL", 30*time.Second), "Intervalo de sincronização contínua do Store para o pool")
	torProxyAddr := flag.String("tor-proxy", envOr("TOR_PROXY_ADDR", ""), "Tor SOCKS5 externo opcional (vazio usa torogo nativo)")
	proxyFile := flag.String("proxy-file", envOr("PROXILITE_PROXY_FILE", "proxies.txt"), "Arquivo local de proxies")
	providersFile := flag.String("providers-file", envOr(proxilite.EnvProvidersFile, ""), "Arquivo JSON com fontes/provedores de proxies")
	autoHarvest := flag.Bool("auto-harvest", envBool("PROXILITE_AUTO_HARVEST", true), "Habilita coleta automática de proxies em background")
	minProxies := flag.Int("min-proxies", envInt("PROXILITE_MIN_PROXIES", 10), "Mínimo de proxies vivos desejados no pool")
	harvestWorkers := flag.Int("harvest-workers", envInt("PROXILITE_HARVEST_WORKERS", 3), "Workers paralelos de coleta")
	workerConcurrency := flag.Int("worker-concurrency", envInt("PROXILITE_WORKER_CONCURRENCY", 20), "Goroutines paralelas de validação no modo -role worker")
	fillInterval := flag.Duration("fill-interval", envDuration("PROXILITE_FILL_INTERVAL", 10*time.Minute), "Intervalo de verificação do pool")
	dialTimeout := flag.Duration("dial-timeout", envDuration("PROXILITE_DIAL_TIMEOUT", 10*time.Second), "Timeout de dial por proxy")
	databaseURL := flag.String("database-url", envOr("DATABASE_URL", ""), "URL PostgreSQL opcional (prioritário sobre Redis)")
	redisAddr := flag.String("redis-addr", envOr("REDIS_ADDR", ""), "Endereço Redis opcional (host:port)")
	redisURL := flag.String("redis-url", envOr("REDIS_URL", ""), "URL Redis opcional (redis://...)")
	redisPassword := flag.String("redis-password", envOr("REDIS_PASSWORD", ""), "Senha Redis opcional")
	redisKey := flag.String("redis-key", envOr("REDIS_KEY", store.DefaultKey), "Chave Sorted Set no Redis")
	redisTTL := flag.Duration("redis-ttl", envDuration("REDIS_TTL", store.DefaultTTL), "TTL dos proxies no Redis")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	roleNorm := strings.ToLower(strings.TrimSpace(*role))
	mode := server.ParseMode(*modeStr)
	log.Printf("[PROXILITE] iniciando daemon (role=%s, mode=%s, chain_via_tor=%v, http=%s, socks5=%s, admin=%s)",
		roleNorm, mode, *chainViaTor, *httpAddr, *socksAddr, *adminAddr)

	// 1. Cliente Tor nativo (torogo) ou externo
	var torClient *tor.Client
	tc, err := tor.NewClient(
		tor.WithProxyAddr(*torProxyAddr),
		tor.WithTimeout(45*time.Second),
		tor.WithCommonHeaders(true),
	)
	if err != nil {
		log.Printf("[PROXILITE] aviso: cliente Tor indisponível (%v)", err)
	} else {
		torClient = tc
		defer torClient.Close()
		log.Printf("[PROXILITE] cliente Tor pronto (torogo nativo=%v)", *torProxyAddr == "")
	}

	// 2. Store (PostgreSQL prioritário, ou Redis)
	var proxyStore store.ProxyStore
	if *databaseURL != "" {
		pgStore, pgErr := store.NewPostgres(ctx, *databaseURL)
		if pgErr != nil {
			log.Printf("[PROXILITE] aviso: PostgreSQL indisponível (%v)", pgErr)
		} else {
			proxyStore = pgStore
			defer proxyStore.Close()
			log.Printf("[PROXILITE] PostgreSQL conectado")
		}
	} else if *redisURL != "" || *redisAddr != "" {
		s, sErr := store.New(store.Config{
			URL:      *redisURL,
			Addr:     *redisAddr,
			Password: *redisPassword,
			Key:      *redisKey,
			TTL:      *redisTTL,
		})
		if sErr != nil {
			log.Printf("[PROXILITE] aviso: Redis indisponível (%v)", sErr)
		} else {
			proxyStore = s
			defer proxyStore.Close()
			log.Printf("[PROXILITE] Redis conectado (key=%s, ttl=%v)", *redisKey, *redisTTL)
		}
	}

	// Modo worker distribuído: apenas coleta e valida candidatos no Store compartilhado.
	if roleNorm == "worker" {
		if proxyStore == nil {
			log.Fatalf("[FATAL] -role worker requer -database-url ou -redis-url/-redis-addr")
		}
		var torDialer proxy.Dialer
		if torClient != nil {
			torDialer = torClient.Dialer()
		}
		tester, tErr := validator.NewTester(validator.Config{
			TorProxyAddr: *torProxyAddr,
			TorDialer:    torDialer,
			Timeout:      *dialTimeout,
		})
		if tErr != nil {
			log.Fatalf("[FATAL] falha ao inicializar validator: %v", tErr)
		}
		probe := func(pCtx context.Context, proxyURL string) (bool, bool, error) {
			res := tester.Test(pCtx, proxyURL)
			if res.Alive {
				return true, false, nil
			}
			return false, false, nil
		}
		var collectHTTP *http.Client
		if torClient != nil {
			collectHTTP = torClient.HTTPClient()
		} else {
			collectHTTP = &http.Client{Timeout: 30 * time.Second}
		}
		var providers []proxilite.Provider
		if *providersFile != "" {
			if p, pErr := proxilite.LoadProvidersFromFile(*providersFile); pErr != nil {
				log.Printf("[PROXILITE] aviso ao carregar providers de %s: %v", *providersFile, pErr)
			} else {
				providers = p
			}
		}
		w := worker.New(worker.Config{
			Concurrency: *workerConcurrency,
			ValidTTL:    *redisTTL,
			Logger: func(format string, args ...any) {
				log.Printf("[WORKER] "+format, args...)
			},
		}, proxyStore, probe, worker.DefaultCollectCandidates(collectHTTP, providers...))
		w.Run(ctx)
		log.Printf("[PROXILITE] worker encerrado.")
		return
	}

	dialer := server.NewRotatingDialer(mode, torClient, *dialTimeout)
	dialer.SetCooldown(*cooldown)
	dialer.SetChainViaTor(*chainViaTor)

	// 3. Hidratação inicial do pool (Store + arquivo local)
	if proxyStore != nil {
		if routes, rErr := proxyStore.GetValid(ctx); rErr == nil && len(routes) > 0 {
			n := dialer.AddRoutes(routes)
			log.Printf("[PROXILITE] +%d proxies hidratados do Store", n)
		}
		dialer.StartSync(ctx, proxyStore.GetValid, *storeSyncInterval)
	}
	if *proxyFile != "" {
		if routes, fErr := proxilite.LoadRoutesFromFile(*proxyFile); fErr == nil && len(routes) > 0 {
			n := dialer.AddRoutes(routes)
			log.Printf("[PROXILITE] +%d proxies carregados de %s", n, *proxyFile)
		}
	}

	// 4. Coleta automática em background (quando não estiver em modo tor-only ou role=proxy com store)
	var harvesting atomic.Bool
	runHarvest := func() {
		if mode == server.ModeTor {
			return
		}
		if !harvesting.CompareAndSwap(false, true) {
			return
		}
		defer harvesting.Store(false)

		hCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()

		log.Printf("[PROXILITE] iniciando colheita (vivos=%d, meta=%d)...", dialer.AliveCount(), *minProxies)
		routes, hErr := proxilite.HarvestWithOptions(hCtx, proxilite.HarvestOptions{
			TorProxyAddr:   *torProxyAddr,
			OutputFile:     *proxyFile,
			ProvidersFile:  *providersFile,
			TargetCount:    *minProxies,
			HarvestWorkers: *harvestWorkers,
			Store:          proxyStore,
			StoreTTL:       *redisTTL,
			OnProxyFound: func(proxyURL string) {
				if r, ok := proxilite.ParseRoute(proxyURL); ok {
					dialer.AddRoutes([]proxilite.Route{r})
				}
			},
			Logger: func(format string, args ...interface{}) {
				log.Printf("[HARVEST] "+format, args...)
			},
		})
		if hErr != nil {
			log.Printf("[PROXILITE] aviso na colheita: %v", hErr)
		}
		if len(routes) > 0 {
			added := dialer.AddRoutes(routes)
			log.Printf("[PROXILITE] colheita finalizada: +%d novos proxies (vivos=%d)", added, dialer.AliveCount())
		}
	}

	if *autoHarvest && mode != server.ModeTor && !(roleNorm == "proxy" && proxyStore != nil) {
		go func() {
			if dialer.AliveCount() < *minProxies {
				runHarvest()
			}
			ticker := time.NewTicker(*fillInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if dialer.AliveCount() < *minProxies {
						runHarvest()
					}
				}
			}
		}()
	}

	// 5. Listeners HTTP Proxy, SOCKS5 e Admin
	if *httpAddr != "" {
		httpSrv := &http.Server{
			Addr:              *httpAddr,
			Handler:           server.NewHTTPProxy(dialer),
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			log.Printf("[PROXILITE] HTTP/HTTPS proxy ouvindo em %s", *httpAddr)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("[FATAL] HTTP proxy falhou: %v", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
	}

	if *socksAddr != "" {
		go func() {
			log.Printf("[PROXILITE] SOCKS5 proxy ouvindo em %s", *socksAddr)
			if err := server.ListenAndServeSOCKS5(ctx, *socksAddr, dialer); err != nil {
				log.Fatalf("[FATAL] SOCKS5 proxy falhou: %v", err)
			}
		}()
	}

	if *adminAddr != "" {
		adminSrv := &http.Server{
			Addr:              *adminAddr,
			Handler:           server.NewAdminMux(dialer, runHarvest),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[PROXILITE] Admin API ouvindo em %s", *adminAddr)
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("[PROXILITE] Admin API encerrada: %v", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = adminSrv.Shutdown(shutCtx)
		}()
	}

	<-ctx.Done()
	log.Printf("[PROXILITE] encerrando daemon...")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
