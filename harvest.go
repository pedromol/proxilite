package proxilite

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/pedromol/proxilite/tor"
)

// HarvestOptions reúne todas as opções configuráveis para a colheita de proxies.
type HarvestOptions struct {
	TorProxyAddr     string
	OutputFile       string
	TargetCount      int
	HarvestWorkers   int
	APIURL           string
	FallbackRepoBase string
	Providers        []Provider
	ProvidersFile    string
	Store            Store
	StoreTTL         time.Duration
	Scrapers         []Route
	ScraperClientFn  func(route Route) *http.Client
	OnProxyFound     func(proxyURL string)
	Probe            ProbeFunc
	Hooks            *Hooks
	Logger           func(format string, args ...interface{})
}

// HarvestProxies é um alias de conveniência que invoca HarvestWithOptions.
func HarvestProxies(ctx context.Context, torProxyAddr, outputFile string, targetCount int, scrapers ...Route) ([]Route, error) {
	return HarvestWithOptions(ctx, HarvestOptions{
		TorProxyAddr: torProxyAddr,
		OutputFile:   outputFile,
		TargetCount:  targetCount,
		Scrapers:     scrapers,
	})
}

// HarvestWithOptions coleta novos proxies usando proxies reciclados ou Tor (com suporte a multicircuito e persistência opcional),
// e retorna as rotas descobertas salvas no arquivo local.
func HarvestWithOptions(ctx context.Context, opts HarvestOptions) ([]Route, error) {
	targetCount := opts.TargetCount
	if targetCount <= 0 {
		targetCount = 15
	}
	outputFile := opts.OutputFile
	if outputFile == "" {
		outputFile = "proxies.txt"
	}
	torProxyAddr := opts.TorProxyAddr
	scrapers := opts.Scrapers

	var tc *tor.Client
	if torProxyAddr != "" {
		// Tenta conectar no Tor externo (com retry breve caso o sidecar ainda esteja concluindo o bootstrap)
		checkDeadline := time.Now().Add(4 * time.Second)
		var lastCheckErr error
		for time.Now().Before(checkDeadline) {
			client, err := tor.NewClient(
				tor.WithProxyAddr(torProxyAddr),
				tor.WithTimeout(45*time.Second),
				tor.WithCommonHeaders(true),
			)
			if err == nil {
				checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				checkRes, cErr := client.Check(checkCtx)
				cancel()
				if cErr == nil && checkRes.IsTor {
					tc = client
					break
				}
				_ = client.Close()
				lastCheckErr = cErr
			} else {
				lastCheckErr = err
			}

			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}

		if tc == nil {
			if len(scrapers) > 0 {
				opts.Hooks.debugf("[PROXILITE] Tor externo (%s) indisponível (%v), mas %d proxies reciclados disponíveis; prosseguindo sem Tor", torProxyAddr, lastCheckErr, len(scrapers))
			} else {
				return nil, fmt.Errorf("Tor obrigatório em %s para colheita anônima: %v", torProxyAddr, lastCheckErr)
			}
		}
	} else {
		client, err := tor.NewClient(
			tor.WithTimeout(45*time.Second),
			tor.WithCommonHeaders(true),
		)
		if err != nil {
			if len(scrapers) > 0 {
				opts.Hooks.debugf("[PROXILITE] Tor nativo indisponível (%v), mas %d proxies reciclados disponíveis; prosseguindo sem Tor", err, len(scrapers))
			} else {
				return nil, fmt.Errorf("Tor nativo obrigatório para colheita anônima: %w", err)
			}
		} else {
			tc = client
		}
	}

	if tc != nil {
		defer tc.Close()
		opts.Hooks.debugf("[PROXILITE] cliente Tor pronto para colheita anônima")
	}

	logger := opts.Logger
	if logger == nil && opts.Hooks != nil && opts.Hooks.OnDebug != nil {
		logger = func(format string, args ...interface{}) {
			opts.Hooks.debugf("[PROXILITE] "+format, args...)
		}
	}

	providers := opts.Providers
	apiURL := opts.APIURL
	fallbackRepo := opts.FallbackRepoBase
	if opts.ProvidersFile != "" {
		if pCfg, pErr := LoadProviderConfigFromFile(opts.ProvidersFile); pErr == nil && pCfg != nil {
			if len(providers) == 0 {
				providers = pCfg.BuildProviders()
			}
			if apiURL == "" {
				apiURL = pCfg.APIURL
			}
			if fallbackRepo == "" {
				fallbackRepo = pCfg.FallbackRepoBase
			}
		} else if pErr != nil {
			opts.Hooks.warnf("erro ao carregar providers de %s: %v", opts.ProvidersFile, pErr)
		}
	}

	hCfg := Config{
		OutputFile:       outputFile,
		Format:           "txt",
		BatchSize:        100,
		TargetCount:      targetCount,
		Delay:            200 * time.Millisecond,
		APIURL:           apiURL,
		FallbackRepoBase: fallbackRepo,
		ValidateProxies:  true,
		TestTimeout:      10000 * time.Millisecond,
		Concurrency:      35,
		HarvestWorkers:   opts.HarvestWorkers,
		Providers:        providers,
		Store:            opts.Store,
		StoreTTL:         opts.StoreTTL,
		Scrapers:         scrapers,
		ScraperClientFn:  opts.ScraperClientFn,
		OnProxyFound:     opts.OnProxyFound,
		Probe:            opts.Probe,
		Hooks:            opts.Hooks,
		Logger:           logger,
	}

	harvester := NewHarvester(tc, hCfg)
	_, runErr := harvester.Run(ctx)
	if runErr != nil {
		opts.Hooks.warnf("harvester: %v", runErr)
	}

	return LoadRoutesFromFile(outputFile)
}
