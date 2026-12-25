package proxilite

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pedromol/proxilite/httpx"
	"github.com/pedromol/proxilite/tor"
	"github.com/pedromol/proxilite/validator"
	"golang.org/x/net/proxy"
)

// EnvAPIURL permite configurar a URL da API principal de coleta via variável de ambiente.
const EnvAPIURL = "PROXILITE_API_URL"

// EnvFallbackRepoBase permite configurar a base de repositório fallback via variável de ambiente.
const EnvFallbackRepoBase = "PROXILITE_FALLBACK_REPO_BASE"

func isIgnoredProxy(proxy string) bool {
	return strings.Contains(proxy, ":4145")
}

// Geolocation contains geographic info for a proxy.
type Geolocation struct {
	Country string `json:"country"`
	City    string `json:"city"`
}

// ProxyEntry represents a single proxy object returned by Proxifly.
type ProxyEntry struct {
	Proxy       string      `json:"proxy"`
	Protocol    string      `json:"protocol"`
	IP          string      `json:"ip"`
	Port        int         `json:"port"`
	HTTPS       bool        `json:"https"`
	Anonymity   string      `json:"anonymity"`
	Score       float64     `json:"score"`
	Geolocation Geolocation `json:"geolocation"`
}

// Config configures the proxy harvesting process.
type Config struct {
	OutputFile      string
	Format          string // "txt" or "json"
	Protocol        string // "http", "https", "socks4", "socks5"
	Country         string // 2-letter ISO country code (e.g. "US", "DE")
	BatchSize       int    // Quantity per request (default: 20, max: 100)
	TargetCount     int    // Total proxies to collect (0 = run indefinitely)
	Delay           time.Duration
	APIURL           string
	APIReferer       string
	FallbackRepoBase string
	ValidateProxies  bool          // test each proxy through Tor before saving (default: true)
	TestURL         string        // target URL to test proxy against
	TestTimeout     time.Duration // timeout per proxy test (default: 6s)
	Concurrency     int           // workers for concurrent testing (default: 35)
	HarvestWorkers  int           // workers paralelos de coleta na API do Proxifly (default: 1)
	Providers       []Provider    // provedores adicionais ativos por default
	Store           Store                       // persistência opcional (ex: Redis/Godis)
	StoreTTL        time.Duration               // TTL dos proxies no Store (default: 12h)
	Logger          func(format string, args ...interface{})
	Scrapers        []Route                     // proxies reciclados prioritários para busca direta
	ScraperClientFn func(route Route) *http.Client // construtor opcional de cliente para scrapers
	OnProxyFound    func(proxyURL string)       // callback em tempo real quando um proxy vivo é salvo
	Probe           ProbeFunc                   // sonda opcional específica do serviço alvo após validação básica
	Hooks           *Hooks                      // callbacks opcionais de observabilidade
}

type scraperClient struct {
	route     Route
	client    *http.Client
	exhausted bool
}

// Harvester manages fetching proxies through recycled scrapers or Tor, validating them through Tor,
// and appending valid ones to disk.
type Harvester struct {
	cfg        Config
	torClient  *tor.Client
	tester     *validator.Tester
	seen       map[string]bool
	seenMu     sync.Mutex
	scrapers   []scraperClient
	scraperIdx int
	scrapersMu sync.RWMutex
}

// NewHarvester creates a new Harvester instance.
func NewHarvester(torClient *tor.Client, cfg Config) *Harvester {
	if cfg.OutputFile == "" {
		cfg.OutputFile = "proxies.txt"
	}
	if cfg.Format == "" {
		cfg.Format = "txt"
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 100
	}
	if cfg.BatchSize > 100 {
		cfg.BatchSize = 100
	}
	if cfg.Delay <= 0 {
		cfg.Delay = 300 * time.Millisecond
	}
	envProvCfg, _ := LoadProviderConfigFromEnv()
	if cfg.APIURL == "" {
		if v := strings.TrimSpace(os.Getenv(EnvAPIURL)); v != "" {
			cfg.APIURL = v
		} else if envProvCfg != nil && envProvCfg.APIURL != "" {
			cfg.APIURL = envProvCfg.APIURL
		}
	}
	if cfg.FallbackRepoBase == "" {
		if v := strings.TrimSpace(os.Getenv(EnvFallbackRepoBase)); v != "" {
			cfg.FallbackRepoBase = v
		} else if envProvCfg != nil && envProvCfg.FallbackRepoBase != "" {
			cfg.FallbackRepoBase = envProvCfg.FallbackRepoBase
		}
	}
	if cfg.TestTimeout <= 0 {
		cfg.TestTimeout = 10 * time.Second
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 35
	}
	if cfg.HarvestWorkers <= 0 {
		cfg.HarvestWorkers = 1
	}
	if cfg.Providers == nil && envProvCfg != nil {
		cfg.Providers = envProvCfg.BuildProviders()
	}
	if cfg.StoreTTL <= 0 {
		cfg.StoreTTL = 12 * time.Hour
	}
	if cfg.Logger == nil {
		cfg.Logger = func(format string, args ...interface{}) {
			fmt.Printf(format+"\n", args...)
		}
	}

	var tester *validator.Tester
	if cfg.ValidateProxies {
		var dialer proxy.Dialer
		if torClient != nil {
			dialer = torClient.Dialer()
		}
		var torProxyAddr string
		if torClient != nil {
			torProxyAddr = torClient.ProxyAddr()
		}
		t, err := validator.NewTester(validator.Config{
			TorDialer:    dialer,
			TorProxyAddr: torProxyAddr,
			TestURL:      cfg.TestURL,
			Timeout:      cfg.TestTimeout,
		})
		if err == nil {
			tester = t
		}
	}

	var scrapers []scraperClient
	for _, r := range cfg.Scrapers {
		if r.ProxyURL != nil {
			var cl *http.Client
			if cfg.ScraperClientFn != nil {
				cl = cfg.ScraperClientFn(r)
			} else {
				cl = defaultScraperHTTPClient(r.ProxyURL)
			}
			if cl != nil {
				scrapers = append(scrapers, scraperClient{
					route:  r,
					client: cl,
				})
			}
		}
	}

	return &Harvester{
		cfg:       cfg,
		torClient: torClient,
		tester:    tester,
		seen:      make(map[string]bool),
		scrapers:  scrapers,
	}
}

// Run starts the harvesting loop. As proxies are fetched, they are tested
// through Tor; only functional proxies are appended to the output file.
func (h *Harvester) Run(ctx context.Context) (int, error) {
	h.loadExistingProxies()

	// Hidrata h.seen com os proxies descartados (blacklist) mantidos no Redis/Godis, se configurado
	if h.cfg.Store != nil {
		if deadList, err := h.cfg.Store.GetDead(ctx); err == nil && len(deadList) > 0 {
			h.seenMu.Lock()
			deadAdded := 0
			for _, deadProxy := range deadList {
				if !h.seen[deadProxy] {
					h.seen[deadProxy] = true
					deadAdded++
				}
			}
			h.seenMu.Unlock()
			if deadAdded > 0 {
				h.cfg.Logger("📦 Carregados %d proxies descartados (blacklist) do Redis com TTL ativo", deadAdded)
			}
		}
	}

	dir := filepath.Dir(h.cfg.OutputFile)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	file, err := os.OpenFile(h.cfg.OutputFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return 0, fmt.Errorf("failed to open output file %s: %w", h.cfg.OutputFile, err)
	}
	defer file.Close()

	filters := []string{}
	if h.cfg.Protocol != "" {
		filters = append(filters, fmt.Sprintf("protocol=%s", h.cfg.Protocol))
	}
	if h.cfg.Country != "" {
		filters = append(filters, fmt.Sprintf("country=%s", h.cfg.Country))
	}
	filterDesc := "none"
	if len(filters) > 0 {
		filterDesc = strings.Join(filters, ", ")
	}

	h.cfg.Logger("🚀 Starting Proxifly proxy harvester")
	h.cfg.Logger("   Output file:    %s (%d known proxies already in file)", h.cfg.OutputFile, len(h.seen))
	h.cfg.Logger("   Batch size:     %d | Target count: %d | Format: %s", h.cfg.BatchSize, h.cfg.TargetCount, h.cfg.Format)
	h.cfg.Logger("   Filters:        %s", filterDesc)
	h.cfg.Logger("   Validate Tor:   %v (test through Tor before saving)", h.cfg.ValidateProxies)
	if len(h.scrapers) > 0 {
		h.cfg.Logger("   Scrapers pool:  %d proxies reciclados para coleta direta (Tor como fallback)", len(h.scrapers))
	}
	if h.torClient != nil {
		h.cfg.Logger("   Tor exit IP:    %s", h.torClient.LastExitIP())
	}
	if h.cfg.HarvestWorkers > 1 {
		h.cfg.Logger("   Harvest workers: %d workers concorrentes na API do Proxifly (multicircuito Tor)", h.cfg.HarvestWorkers)
	}
	if h.cfg.Store != nil {
		h.cfg.Logger("   Redis store:    ativo (chave: %s, TTL: %v)", h.cfg.Store.Key(), h.cfg.StoreTTL)
	}

	totalNew := 0
	consecutiveEmpty := 0
	triedRepoFallback := false
	var fileMu sync.Mutex

	defer func() {
		h.scrapersMu.Lock()
		for _, s := range h.scrapers {
			s.client.CloseIdleConnections()
		}
		h.scrapersMu.Unlock()
	}()

	if h.cfg.HarvestWorkers > 1 && h.torClient != nil {
		return h.runParallel(ctx, file)
	}

	for {
		select {
		case <-ctx.Done():
			h.cfg.Logger("🛑 Harvesting cancelled: %v", ctx.Err())
			return totalNew, ctx.Err()
		default:
		}

		// Se todos os scrapers estão exaustos e não há cliente Tor, encerra com erro
		h.scrapersMu.RLock()
		activeScrapers := 0
		for _, s := range h.scrapers {
			if !s.exhausted {
				activeScrapers++
			}
		}
		h.scrapersMu.RUnlock()
		if len(h.scrapers) > 0 && activeScrapers == 0 && h.torClient == nil {
			return totalNew, fmt.Errorf("todos os scrapers proxies reciclados estão exaustos e cliente Tor não está disponível")
		}

		if h.cfg.TargetCount > 0 && totalNew >= h.cfg.TargetCount {
			h.cfg.Logger("🎯 Reached target count of %d proxies!", h.cfg.TargetCount)
			break
		}

		entries, isRateLimited, statusMsg, source, err := h.fetchBatch(ctx)
		if err != nil {
			h.cfg.Logger("⚠️  Request error (via %s): %v", source, err)
			h.scrapersMu.RLock()
			active := 0
			for _, s := range h.scrapers {
				if !s.exhausted {
					active++
				}
			}
			h.scrapersMu.RUnlock()
			if len(h.scrapers) > 0 && active == 0 && h.torClient == nil {
				return totalNew, fmt.Errorf("todos os scrapers proxies reciclados estão exaustos e cliente Tor não está disponível: %w", err)
			}
			time.Sleep(2 * time.Second)
			continue
		}

		if isRateLimited {
			if source == "tor" {
				if h.torClient != nil {
					currIP := h.torClient.LastExitIP()
					if currIP != "" {
						h.torClient.BanExitIP(currIP, 10*time.Minute)
						h.cfg.Logger("🚫 Exit IP Tor %s banido temporariamente por rate-limit no Proxifly", currIP)
					}
				}
				h.cfg.Logger("⏳ Rate limit detected no Tor (%s). Reconnecting Tor to rotate exit IP...", statusMsg)
				if h.torClient != nil {
					newResult, rotErr := h.torClient.Reconnect(ctx)
					if rotErr != nil {
						h.cfg.Logger("❌ Tor reconnection failed: %v. Retrying in 3s...", rotErr)
						time.Sleep(3 * time.Second)
					} else {
						h.cfg.Logger("✅ Tor reconnected successfully! New exit IP: %s", newResult.IP)
						// Update tester with new proxy auth if applicable
						if h.cfg.ValidateProxies {
							var dialer proxy.Dialer
							dialer = h.torClient.Dialer()
							t, err := validator.NewTester(validator.Config{
								TorDialer:    dialer,
								TorProxyAddr: h.torClient.ProxyAddr(),
								TestURL:      h.cfg.TestURL,
								Timeout:      h.cfg.TestTimeout,
							})
							if err == nil {
								h.tester = t
							}
						}
					}
				}
			} else {
				h.cfg.Logger("⏳ Rate limit detected via %s (%s). Alternando fonte...", source, statusMsg)
				if strings.HasPrefix(source, "proxy: ") {
					scraperLabel := strings.TrimPrefix(source, "proxy: ")
					h.scrapersMu.Lock()
					for i := range h.scrapers {
						if h.scrapers[i].route.Label == scraperLabel {
							h.scrapers[i].exhausted = true
							h.scrapers[i].client.CloseIdleConnections()
							break
						}
					}
					h.scrapersMu.Unlock()
				}
			}
			time.Sleep(1 * time.Second)
			continue
		}

		// Handle empty responses from the API
		if len(entries) == 0 {
			consecutiveEmpty++
			h.cfg.Logger("ℹ️  Server returned 0 proxies for current query (%s).", statusMsg)

			if !triedRepoFallback {
				h.cfg.Logger("📦 Querying Proxifly repository list for %s...", filterDesc)
				repoEntries, repoErr := h.fetchFromRepo(ctx)
				if repoErr == nil && len(repoEntries) > 0 {
					triedRepoFallback = true
					h.cfg.Logger("✅ Found %d proxies from Proxifly repository!", len(repoEntries))
					entries = repoEntries
				} else {
					h.cfg.Logger("⚠️  Could not fetch from repository: %v", repoErr)
				}
			}

			if len(entries) == 0 {
				if consecutiveEmpty >= 3 {
					h.cfg.Logger("⚠️  Proxifly sem proxies novos após %d tentativas. Consultando %d provedores adicionais em paralelo...", consecutiveEmpty, len(h.cfg.Providers))
					provEntries := h.fetchFromProviders(ctx, nil)
					if len(provEntries) > 0 {
						h.cfg.Logger("✅ Coletados %d proxies adicionais dos provedores externos!", len(provEntries))
						entries = provEntries
					} else {
						h.cfg.Logger("⚠️  Nenhum proxy retornado pelos provedores externos. Encerrando ciclo.")
						break
					}
				}
				time.Sleep(2 * time.Second)
				continue
			}
		}

		consecutiveEmpty = 0

		// Filter unseen entries from the current batch
		var unseen []ProxyEntry
		h.seenMu.Lock()
		for _, e := range entries {
			if e.Proxy != "" && !h.seen[e.Proxy] && !isIgnoredProxy(e.Proxy) {
				h.seen[e.Proxy] = true
				unseen = append(unseen, e)
			}
		}
		h.seenMu.Unlock()

		if len(unseen) == 0 {
			h.cfg.Logger("ℹ️  Received %d proxies, but all were already seen. Continuing...", len(entries))
			if triedRepoFallback {
				break
			}
			time.Sleep(h.cfg.Delay)
			continue
		}

		// If validation is enabled, test each candidate proxy through the Tor network
		if h.cfg.ValidateProxies && h.tester != nil {
			h.cfg.Logger("🔍 Testing %d candidate proxies through Tor network (concurrency: %d)...", len(unseen), h.cfg.Concurrency)
			batchSaved := 0
			deadCount := 0

			h.cfg.Hooks.collected(len(unseen))
			h.cfg.Hooks.pendingDelta(len(unseen))

			jobs := make(chan ProxyEntry, len(unseen))
			for _, item := range unseen {
				jobs <- item
			}
			close(jobs)

			var wg sync.WaitGroup
			numWorkers := h.cfg.Concurrency
			if numWorkers > len(unseen) {
				numWorkers = len(unseen)
			}

			for i := 0; i < numWorkers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for entry := range jobs {
						func(entry ProxyEntry) {
							defer h.cfg.Hooks.pendingDelta(-1)

							select {
							case <-ctx.Done():
								return
							default:
							}

							fileMu.Lock()
							if h.cfg.TargetCount > 0 && totalNew >= h.cfg.TargetCount {
								fileMu.Unlock()
								return
							}
							fileMu.Unlock()

							res := h.tester.Test(ctx, entry.Proxy)
							if res.Alive {
								// Se houver sonda customizada configurada, valida a aptidão do proxy no serviço alvo antes de salvar
								if h.cfg.Probe != nil {
									qcAlive, qcExhausted, qcErr := h.cfg.Probe(ctx, entry.Proxy)
									if !qcAlive {
										errStr := ""
										if qcErr != nil {
											errStr = qcErr.Error()
										}
										h.cfg.Hooks.discarded(entry.Proxy, errStr, 0, qcExhausted)
										fileMu.Lock()
										deadCount++
										if qcExhausted {
											if h.cfg.Store != nil {
												_ = h.cfg.Store.MarkExhausted(ctx, entry.Proxy, h.cfg.StoreTTL)
											}
											h.cfg.Logger("  ⏳ [QUOTA EXHAUSTED] %s -> reciclado para scrapers", entry.Proxy)
										} else {
											if h.cfg.Store != nil {
												_, _ = h.cfg.Store.SaveDead(ctx, h.cfg.StoreTTL, entry.Proxy)
											}
											h.cfg.Logger("  ❌ [INVALID UPSTREAM] %s (%v) -> descartado", entry.Proxy, qcErr)
										}
										fileMu.Unlock()
										return
									}
								}

								fileMu.Lock()
								if h.cfg.TargetCount > 0 && totalNew >= h.cfg.TargetCount {
									fileMu.Unlock()
									return
								}

								var line string
								if h.cfg.Format == "json" {
									b, _ := json.Marshal(entry)
									line = string(b) + "\n"
								} else {
									line = entry.Proxy + "\n"
								}

								if _, err := file.WriteString(line); err == nil {
									_ = file.Sync()
									totalNew++
									batchSaved++
									h.cfg.Hooks.validatedOK(entry.Proxy)
									if h.cfg.Store != nil {
										_, _ = h.cfg.Store.SaveRaw(ctx, h.cfg.StoreTTL, entry.Proxy)
									}
									if h.cfg.OnProxyFound != nil {
										h.cfg.OnProxyFound(entry.Proxy)
									}
									h.cfg.Logger("  ✅ [ALIVE+QUOTA] %s (latency: %dms, HTTP %d) -> salvo no pool [Total: %d]",
										entry.Proxy, res.LatencyMs, res.StatusCode, totalNew)
								}
								fileMu.Unlock()
							} else {
								h.cfg.Hooks.discarded(entry.Proxy, res.Error, res.StatusCode, false)
								fileMu.Lock()
								deadCount++
								// Truncate long error messages for cleaner logs
								errMsg := res.Error
								if len(errMsg) > 60 {
									errMsg = errMsg[:60] + "..."
								}
								if h.cfg.Store != nil {
									_, _ = h.cfg.Store.SaveDead(ctx, h.cfg.StoreTTL, entry.Proxy)
								}
								h.cfg.Logger("  ❌ [DEAD]  %s (%s) -> discarded", entry.Proxy, errMsg)
								fileMu.Unlock()
							}
						}(entry)
					}
				}()
			}
			wg.Wait()
			// Drena eventuais itens não processados do canal para manter PendingValidation exato
			rem := int64(0)
			for range jobs {
				rem++
			}
			if rem > 0 {
				h.cfg.Hooks.pendingDelta(-int(rem))
			}

			h.cfg.Logger("📊 Batch summary: %d alive & saved, %d dead & discarded (total saved: %d)",
				batchSaved, deadCount, totalNew)
		} else {
			// Direct saving without validation
			batchSaved := 0
			for _, entry := range unseen {
				var line string
				if h.cfg.Format == "json" {
					b, _ := json.Marshal(entry)
					line = string(b) + "\n"
				} else {
					line = entry.Proxy + "\n"
				}

				if _, err := file.WriteString(line); err == nil {
					batchSaved++
					totalNew++
					if h.cfg.Store != nil {
						_, _ = h.cfg.Store.SaveRaw(ctx, h.cfg.StoreTTL, entry.Proxy)
					}
				}
				if h.cfg.TargetCount > 0 && totalNew >= h.cfg.TargetCount {
					break
				}
			}
			_ = file.Sync()
			h.cfg.Logger("📥 Appended +%d new proxies (total new: %d, unique in file: %d)", batchSaved, totalNew, len(h.seen))
		}

		if triedRepoFallback {
			break
		}

		time.Sleep(h.cfg.Delay)
	}

	h.cfg.Logger("✨ Done! Successfully saved %d working proxies to %s.", totalNew, h.cfg.OutputFile)
	return totalNew, nil
}

// executeRequest tenta executar uma requisição HTTP através dos scrapers disponíveis (proxies reciclados).
// Caso todos os scrapers falhem ou estejam temporariamente exaustos (ex: 429 no Proxifly), recorre ao cliente Tor (ou ao cl isolado fornecido).
// Retorna a resposta HTTP, a fonte da requisição (ex: "proxy: http://..." ou "tor") e erro caso ocorra.
func (h *Harvester) executeRequest(ctx context.Context, cl *http.Client, targetURL string, referer string) (*http.Response, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}

	h.scrapersMu.Lock()
	numScrapers := len(h.scrapers)
	h.scrapersMu.Unlock()

	if numScrapers > 0 {
		for i := 0; i < numScrapers; i++ {
			if err := ctx.Err(); err != nil {
				return nil, "", err
			}

			h.scrapersMu.Lock()
			idx := (h.scraperIdx + i) % numScrapers
			s := h.scrapers[idx]
			if s.exhausted {
				h.scrapersMu.Unlock()
				continue
			}
			h.scrapersMu.Unlock()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if err != nil {
				return nil, "", err
			}
			httpx.CommonHeaders(req)
			if referer != "" {
				req.Header.Set("Referer", referer)
			}

			resp, err := s.client.Do(req)
			if err != nil {
				s.client.CloseIdleConnections()
				h.scrapersMu.Lock()
				h.scrapers[idx].exhausted = true
				h.scrapersMu.Unlock()
				h.cfg.Logger("⚠️  Scraper proxy %s falhou na conexão: %v. Alternando...", s.route.Label, err)
				continue
			}

			// Se o scraper retornou qualquer status diferente de 200 OK (429, 403, 500, 502, 503, 407...),
			// descarta imediatamente, fecha conexões ociosas e marca como exausto para tentar o próximo scraper ou Tor
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				s.client.CloseIdleConnections()
				h.scrapersMu.Lock()
				h.scrapers[idx].exhausted = true
				h.scrapersMu.Unlock()
				h.cfg.Logger("⏳ Scraper proxy %s recebeu HTTP %d no Proxifly. Marcando como exausto e alternando...", s.route.Label, resp.StatusCode)
				continue
			}

			// Sucesso! Atualiza o índice round-robin
			h.scrapersMu.Lock()
			h.scraperIdx = (idx + 1) % numScrapers
			h.scrapersMu.Unlock()

			return resp, "proxy: " + s.route.Label, nil
		}
	}

	// Fallback para cliente Tor
	if h.torClient == nil && cl == nil {
		return nil, "", fmt.Errorf("nenhum scraper proxy disponível e cliente Tor não configurado")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}
	httpx.CommonHeaders(req)
	if referer != "" {
		req.Header.Set("Referer", referer)
	}

	if cl != nil {
		resp, err := cl.Do(req)
		return resp, "tor", err
	}

	resp, err := h.torClient.Do(req)
	return resp, "tor", err
}

func (h *Harvester) fetchBatch(ctx context.Context) ([]ProxyEntry, bool, string, string, error) {
	return h.fetchBatchWithClient(ctx, nil)
}

func (h *Harvester) fetchBatchWithClient(ctx context.Context, cl *http.Client) ([]ProxyEntry, bool, string, string, error) {
	if strings.TrimSpace(h.cfg.APIURL) == "" {
		return nil, false, "", "none", nil
	}
	reqURL, err := url.Parse(h.cfg.APIURL)
	if err != nil {
		return nil, false, "", "", fmt.Errorf("invalid API URL: %w", err)
	}

	q := reqURL.Query()
	q.Set("format", "json")
	q.Set("quantity", strconv.Itoa(h.cfg.BatchSize))
	if h.cfg.Protocol != "" {
		q.Set("protocol", strings.ToLower(h.cfg.Protocol))
	}
	if h.cfg.Country != "" {
		q.Set("country", strings.ToUpper(h.cfg.Country))
	}
	reqURL.RawQuery = q.Encode()

	resp, source, err := h.executeRequest(ctx, cl, reqURL.String(), h.cfg.APIReferer)
	if err != nil {
		return nil, false, "", source, fmt.Errorf("http request failed via %s: %w", source, err)
	}
	defer resp.Body.Close()

	body, err := httpx.ReadBody(resp)
	if err != nil {
		return nil, false, "", source, fmt.Errorf("failed to read response body: %w", err)
	}

	bodyStr := string(body)

	// Check HTTP status for rate limiting
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, true, "HTTP 429 Too Many Requests", source, nil
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, true, "HTTP 403 Forbidden", source, nil
	}

	// Check response body for rate limit / quota signals
	if strings.Contains(bodyStr, "rate limit") || strings.Contains(bodyStr, "Too Many Requests") ||
		(strings.Contains(bodyStr, "credits") && resp.StatusCode != http.StatusOK) {
		return nil, true, fmt.Sprintf("Status %d with rate limit message", resp.StatusCode), source, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, false, "", source, fmt.Errorf("server returned status %d: %s", resp.StatusCode, bodyStr)
	}

	var entries []ProxyEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		lines := strings.Split(strings.TrimSpace(bodyStr), "\n")
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l != "" && (strings.Contains(l, ":") || strings.Contains(l, "/")) {
				proto := "http"
				if strings.Contains(l, "://") {
					proto = strings.Split(l, "://")[0]
				}
				entries = append(entries, ProxyEntry{
					Proxy:    l,
					Protocol: proto,
				})
			}
		}
		if len(entries) == 0 && bodyStr != "[]" {
			return nil, false, "", source, fmt.Errorf("failed to parse response (%s): %w", bodyStr, err)
		}
	}

	return entries, false, fmt.Sprintf("HTTP %d, returned %d items", resp.StatusCode, len(entries)), source, nil
}

// fetchFromProviders consulta a lista de provedores alternativos configurados e retorna todas as entradas agregadas.
func (h *Harvester) fetchFromProviders(ctx context.Context, cl *http.Client) []ProxyEntry {
	if len(h.cfg.Providers) == 0 {
		return nil
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var allEntries []ProxyEntry

	for _, prov := range h.cfg.Providers {
		wg.Add(1)
		go func(p Provider) {
			defer wg.Done()
			provCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()

			res, err := p.Fetch(provCtx, cl)
			if err != nil {
				h.cfg.Logger("⚠️  Provedor %s falhou: %v", p.Name(), err)
				return
			}
			if len(res) > 0 {
				h.cfg.Logger("📦 Provedor %s retornou %d proxies", p.Name(), len(res))
				mu.Lock()
				allEntries = append(allEntries, res...)
				mu.Unlock()
			}
		}(prov)
	}

	wg.Wait()
	return allEntries
}

func (h *Harvester) fetchFromRepo(ctx context.Context) ([]ProxyEntry, error) {
	base := strings.TrimRight(strings.TrimSpace(h.cfg.FallbackRepoBase), "/")
	if base == "" {
		return nil, fmt.Errorf("fallback repo base não configurado")
	}
	var repoURL string
	if h.cfg.Country != "" {
		repoURL = fmt.Sprintf("%s/countries/%s/data.txt", base, strings.ToUpper(h.cfg.Country))
	} else if h.cfg.Protocol != "" {
		repoURL = fmt.Sprintf("%s/protocols/%s/data.txt", base, strings.ToLower(h.cfg.Protocol))
	} else {
		repoURL = fmt.Sprintf("%s/all/data.txt", base)
	}

	resp, source, err := h.executeRequest(ctx, nil, repoURL, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("repo returned status %d via %s", resp.StatusCode, source)
	}

	body, err := httpx.ReadBody(resp)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(body), "\n")
	var entries []ProxyEntry
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		proto := "http"
		if strings.Contains(line, "://") {
			parts := strings.SplitN(line, "://", 2)
			proto = parts[0]
		}

		if h.cfg.Protocol != "" && !strings.EqualFold(proto, h.cfg.Protocol) {
			continue
		}

		entries = append(entries, ProxyEntry{
			Proxy:    line,
			Protocol: proto,
		})
	}

	return entries, nil
}

func (h *Harvester) loadExistingProxies() {
	file, err := os.Open(h.cfg.OutputFile)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "{") {
			var entry ProxyEntry
			if err := json.Unmarshal([]byte(line), &entry); err == nil && entry.Proxy != "" {
				h.seen[entry.Proxy] = true
				continue
			}
		}

		h.seen[line] = true
	}
}

// runParallel executa a coleta simultânea com múltiplos workers de download pela rede Tor e validação concorrente.
func (h *Harvester) runParallel(ctx context.Context, file *os.File) (int, error) {
	numWorkers := h.cfg.HarvestWorkers
	if numWorkers <= 0 {
		numWorkers = 3
	}

	h.cfg.Logger("⚡ Iniciando colheita paralela multicircuito com %d fetchers e %d validadores...",
		numWorkers, h.cfg.Concurrency)

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var totalNew atomic.Int32
	var fileMu sync.Mutex

	candidateCh := make(chan ProxyEntry, 500)

	// 1. Pool de validadores paralelos
	var valWg sync.WaitGroup
	numValidators := h.cfg.Concurrency
	if numValidators <= 0 {
		numValidators = 35
	}

	for i := 0; i < numValidators; i++ {
		valWg.Add(1)
		go func() {
			defer valWg.Done()
			for entry := range candidateCh {
				stopWorker := func(entry ProxyEntry) bool {
					defer h.cfg.Hooks.pendingDelta(-1)

					select {
					case <-workerCtx.Done():
						return true
					default:
					}

					if h.cfg.TargetCount > 0 && int(totalNew.Load()) >= h.cfg.TargetCount {
						cancel()
						return true
					}

					if h.cfg.ValidateProxies && h.tester != nil {
						res := h.tester.Test(workerCtx, entry.Proxy)
						if res.Alive {
							// Se houver sonda customizada configurada, valida a aptidão do proxy no serviço alvo antes de salvar
							if h.cfg.Probe != nil {
								qcAlive, qcExhausted, qcErr := h.cfg.Probe(workerCtx, entry.Proxy)
								if !qcAlive {
									errStr := ""
									if qcErr != nil {
										errStr = qcErr.Error()
									}
									h.cfg.Hooks.discarded(entry.Proxy, errStr, 0, qcExhausted)
									if qcExhausted {
										if h.cfg.Store != nil {
											_ = h.cfg.Store.MarkExhausted(context.Background(), entry.Proxy, h.cfg.StoreTTL)
										}
										h.cfg.Logger("  ⏳ [QUOTA EXHAUSTED] %s -> reciclado para scrapers", entry.Proxy)
									} else {
										if h.cfg.Store != nil {
											_, _ = h.cfg.Store.SaveDead(context.Background(), h.cfg.StoreTTL, entry.Proxy)
										}
										h.cfg.Logger("  ❌ [INVALID UPSTREAM] %s (%v) -> descartado", entry.Proxy, qcErr)
									}
									return false
								}
							}

							fileMu.Lock()
							if h.cfg.TargetCount > 0 && int(totalNew.Load()) >= h.cfg.TargetCount {
								fileMu.Unlock()
								cancel()
								return true
							}

							var line string
							if h.cfg.Format == "json" {
								b, _ := json.Marshal(entry)
								line = string(b) + "\n"
							} else {
								line = entry.Proxy + "\n"
							}

							if _, err := file.WriteString(line); err == nil {
								_ = file.Sync()
								savedCount := totalNew.Add(1)
								h.cfg.Hooks.validatedOK(entry.Proxy)
								if h.cfg.Store != nil {
									_, _ = h.cfg.Store.SaveRaw(context.Background(), h.cfg.StoreTTL, entry.Proxy)
								}
								if h.cfg.OnProxyFound != nil {
									h.cfg.OnProxyFound(entry.Proxy)
								}
								h.cfg.Logger("  ✅ [ALIVE+QUOTA] %s (latency: %dms, HTTP %d) -> salvo no pool [Total: %d]",
									entry.Proxy, res.LatencyMs, res.StatusCode, savedCount)
								if h.cfg.TargetCount > 0 && int(savedCount) >= h.cfg.TargetCount {
									fileMu.Unlock()
									cancel()
									return true
								}
							}
							fileMu.Unlock()
						} else {
							h.cfg.Hooks.discarded(entry.Proxy, res.Error, res.StatusCode, false)
							errMsg := res.Error
							if len(errMsg) > 60 {
								errMsg = errMsg[:60] + "..."
							}
							if h.cfg.Store != nil {
								_, _ = h.cfg.Store.SaveDead(context.Background(), h.cfg.StoreTTL, entry.Proxy)
							}
							h.cfg.Logger("  ❌ [DEAD]  %s (%s) -> discarded", entry.Proxy, errMsg)
						}
					} else {
						fileMu.Lock()
						if h.cfg.TargetCount > 0 && int(totalNew.Load()) >= h.cfg.TargetCount {
							fileMu.Unlock()
							cancel()
							return true
						}
						var line string
						if h.cfg.Format == "json" {
							b, _ := json.Marshal(entry)
							line = string(b) + "\n"
						} else {
							line = entry.Proxy + "\n"
						}
						if _, err := file.WriteString(line); err == nil {
							_ = file.Sync()
							savedCount := totalNew.Add(1)
							h.cfg.Hooks.validatedOK(entry.Proxy)
							if h.cfg.Store != nil {
								_, _ = h.cfg.Store.SaveRaw(context.Background(), h.cfg.StoreTTL, entry.Proxy)
							}
							if h.cfg.TargetCount > 0 && int(savedCount) >= h.cfg.TargetCount {
								fileMu.Unlock()
								cancel()
								return true
							}
						}
						fileMu.Unlock()
					}
					return false
				}(entry)
				if stopWorker {
					return
				}
			}
		}()
	}

	// 2. Pool de fetchers paralelos
	var fetchWg sync.WaitGroup
	// Se há provedores adicionais configurados, dispara a consulta concorrente aos provedores logo no início
	if len(h.cfg.Providers) > 0 {
		fetchWg.Add(1)
		go func() {
			defer fetchWg.Done()
			h.cfg.Logger("🌐 Disparando coleta concorrente em %d provedores públicos adicionais...", len(h.cfg.Providers))
			provEntries := h.fetchFromProviders(workerCtx, nil)
			if len(provEntries) > 0 {
				h.seenMu.Lock()
				var unseen []ProxyEntry
				for _, item := range provEntries {
					if item.Proxy != "" && !h.seen[item.Proxy] && !isIgnoredProxy(item.Proxy) {
						h.seen[item.Proxy] = true
						unseen = append(unseen, item)
					}
				}
				h.seenMu.Unlock()

				h.cfg.Logger("✅ Provedores públicos adicionais forneceram %d proxies novos não testados", len(unseen))
				for _, item := range unseen {
					select {
					case <-workerCtx.Done():
						return
					case candidateCh <- item:
						h.cfg.Hooks.collected(1)
						h.cfg.Hooks.pendingDelta(1)
					}
				}
			}
		}()
	}
	for w := 1; w <= numWorkers; w++ {
		fetchWg.Add(1)
		go func(workerID int) {
			defer fetchWg.Done()

			var isolatedClient *http.Client
			if h.torClient != nil {
				isolatedClient = h.torClient.NewIsolatedClient()
			}

			for {
				select {
				case <-workerCtx.Done():
					return
				default:
				}

				if h.cfg.TargetCount > 0 && int(totalNew.Load()) >= h.cfg.TargetCount {
					return
				}

				entries, isRateLimited, statusMsg, source, err := h.fetchBatchWithClient(workerCtx, isolatedClient)
				if err != nil {
					if workerCtx.Err() != nil {
						return
					}
					time.Sleep(1 * time.Second)
					continue
				}

				if isRateLimited {
					if source == "tor" && h.torClient != nil {
						currIP := h.torClient.LastExitIP()
						if currIP != "" {
							h.torClient.BanExitIP(currIP, 10*time.Minute)
							h.cfg.Logger("[Worker %d] 🚫 Exit IP Tor %s banido temporariamente por rate-limit", workerID, currIP)
						}
					}
					h.cfg.Logger("[Worker %d] ⏳ Rate limit (%s). Rotacionando circuito...", workerID, statusMsg)
					time.Sleep(1 * time.Second)
					continue
				}

				if len(entries) > 0 {
					h.seenMu.Lock()
					var unseen []ProxyEntry
					for _, item := range entries {
						if !h.seen[item.Proxy] && !isIgnoredProxy(item.Proxy) {
							h.seen[item.Proxy] = true
							unseen = append(unseen, item)
						}
					}
					h.seenMu.Unlock()

					for _, item := range unseen {
						select {
						case <-workerCtx.Done():
							return
						case candidateCh <- item:
							h.cfg.Hooks.collected(1)
							h.cfg.Hooks.pendingDelta(1)
						}
					}
				}

				time.Sleep(h.cfg.Delay)
			}
		}(w)
	}

	fetchWg.Wait()
	close(candidateCh)
	valWg.Wait()
	rem := int64(0)
	for range candidateCh {
		rem++
	}
	if rem > 0 {
		h.cfg.Hooks.pendingDelta(-int(rem))
	}

	total := int(totalNew.Load())
	h.cfg.Logger("✨ Done! Successfully saved %d working proxies to %s (via parallel Tor harvester).", total, h.cfg.OutputFile)
	return total, nil
}

// defaultScraperHTTPClient constrói um cliente HTTP padrão roteado pelo proxy informado (HTTP, HTTPS ou SOCKS5).
func defaultScraperHTTPClient(proxyURL *url.URL) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
	}
	if proxyURL != nil {
		scheme := strings.ToLower(proxyURL.Scheme)
		if scheme == "socks5" || scheme == "socks5h" {
			if d, err := proxy.FromURL(proxyURL, proxy.Direct); err == nil {
				if cd, ok := d.(proxy.ContextDialer); ok {
					tr.DialContext = cd.DialContext
				} else {
					tr.Dial = d.Dial
				}
			}
		} else {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
}
