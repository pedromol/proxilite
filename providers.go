package proxilite

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pedromol/proxilite/httpx"
)

const (
	// EnvProvidersFile aponta para um arquivo JSON com a configuração de provedores.
	EnvProvidersFile = "PROXILITE_PROVIDERS_FILE"
	// EnvProvidersJSON contém diretamente o JSON com a configuração de provedores.
	EnvProvidersJSON = "PROXILITE_PROVIDERS_JSON"
)

// Provider define uma fonte externa de proxies.
type Provider interface {
	Name() string
	Fetch(ctx context.Context, cl *http.Client) ([]ProxyEntry, error)
}

// SourceSpec define uma URL individual de lista de proxies e seu protocolo padrão opcional.
type SourceSpec struct {
	URL      string `json:"url"`
	Protocol string `json:"protocol,omitempty"`
}

// ProviderSpec descreve um provedor configurável via JSON/arquivo/env.
// Tipos suportados:
//   - "plain" (default): baixa todas as URLs em Sources como linhas de texto.
//   - "plain_fallback": tenta cada URL em Sources em ordem e para na primeira com resultados.
//   - "geonode_json": API JSON paginada no formato {"data": [{"ip", "port", "protocols"}]}.
//   - "vakhov_json": JSON array [{"ip", "port", "http", "socks4", "socks5"}] com FallbackURL opcional.
type ProviderSpec struct {
	Name        string       `json:"name"`
	Type        string       `json:"type,omitempty"`
	Sources     []SourceSpec `json:"sources,omitempty"`
	URL         string       `json:"url,omitempty"`
	FallbackURL string       `json:"fallback_url,omitempty"`
	PageLimit   int          `json:"page_limit,omitempty"`
	MaxPages    int          `json:"max_pages,omitempty"`
}

// ProviderConfig representa o arquivo/payload completo de configuração de fontes de coleta.
type ProviderConfig struct {
	APIURL           string         `json:"api_url,omitempty"`
	FallbackRepoBase string         `json:"fallback_repo_base,omitempty"`
	Providers        []ProviderSpec `json:"providers,omitempty"`
}

// DefaultProviders carrega os provedores configurados via ambiente (PROXILITE_PROVIDERS_JSON ou
// PROXILITE_PROVIDERS_FILE). Retorna slice vazio se nenhuma fonte externa estiver configurada.
func DefaultProviders() []Provider {
	cfg, err := LoadProviderConfigFromEnv()
	if err != nil || cfg == nil {
		return nil
	}
	return cfg.BuildProviders()
}

// LoadProviderConfigFromEnv lê a configuração de provedores de PROXILITE_PROVIDERS_JSON
// ou, se vazio, do arquivo apontado por PROXILITE_PROVIDERS_FILE.
func LoadProviderConfigFromEnv() (*ProviderConfig, error) {
	if raw := strings.TrimSpace(os.Getenv(EnvProvidersJSON)); raw != "" {
		return LoadProviderConfigFromBytes([]byte(raw))
	}
	if path := strings.TrimSpace(os.Getenv(EnvProvidersFile)); path != "" {
		return LoadProviderConfigFromFile(path)
	}
	return nil, nil
}

// LoadProviderConfigFromFile carrega a configuração de provedores a partir de um arquivo JSON.
func LoadProviderConfigFromFile(path string) (*ProviderConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler arquivo de provedores %s: %w", path, err)
	}
	return LoadProviderConfigFromBytes(data)
}

// LoadProviderConfigFromBytes faz parse de um JSON de configuração de provedores.
// Aceita tanto um objeto ProviderConfig quanto um array direto []ProviderSpec.
func LoadProviderConfigFromBytes(data []byte) (*ProviderConfig, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return &ProviderConfig{}, nil
	}
	if trimmed[0] == '[' {
		var specs []ProviderSpec
		if err := json.Unmarshal(trimmed, &specs); err != nil {
			return nil, fmt.Errorf("erro ao decodificar array de provedores: %w", err)
		}
		return &ProviderConfig{Providers: specs}, nil
	}
	var cfg ProviderConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("erro ao decodificar configuração de provedores: %w", err)
	}
	return &cfg, nil
}

// LoadProvidersFromFile é um atalho para carregar diretamente []Provider de um arquivo JSON.
func LoadProvidersFromFile(path string) ([]Provider, error) {
	cfg, err := LoadProviderConfigFromFile(path)
	if err != nil {
		return nil, err
	}
	return cfg.BuildProviders(), nil
}

// LoadProvidersFromBytes é um atalho para carregar diretamente []Provider de bytes JSON.
func LoadProvidersFromBytes(data []byte) ([]Provider, error) {
	cfg, err := LoadProviderConfigFromBytes(data)
	if err != nil {
		return nil, err
	}
	return cfg.BuildProviders(), nil
}

// BuildProviders converte os ProviderSpec configurados em instâncias executáveis de Provider.
func (c *ProviderConfig) BuildProviders() []Provider {
	if c == nil || len(c.Providers) == 0 {
		return nil
	}
	out := make([]Provider, 0, len(c.Providers))
	for _, spec := range c.Providers {
		if p := NewProviderFromSpec(spec); p != nil {
			out = append(out, p)
		}
	}
	return out
}

// NewProviderFromSpec instancia um Provider a partir de um ProviderSpec.
func NewProviderFromSpec(spec ProviderSpec) Provider {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(spec.Type)) {
	case "geonode_json":
		if strings.TrimSpace(spec.URL) == "" {
			return nil
		}
		return &geonodeJSONProvider{spec: spec}
	case "vakhov_json":
		if strings.TrimSpace(spec.URL) == "" {
			return nil
		}
		return &vakhovJSONProvider{spec: spec}
	case "plain_fallback":
		if len(spec.Sources) == 0 && strings.TrimSpace(spec.URL) == "" {
			return nil
		}
		return &plainProvider{spec: spec, fallback: true}
	default:
		if len(spec.Sources) == 0 && strings.TrimSpace(spec.URL) == "" {
			return nil
		}
		return &plainProvider{spec: spec, fallback: false}
	}
}

type plainProvider struct {
	spec     ProviderSpec
	fallback bool
}

func (p *plainProvider) Name() string { return p.spec.Name }

func (p *plainProvider) Fetch(ctx context.Context, cl *http.Client) ([]ProxyEntry, error) {
	sources := make([]protoURL, 0, len(p.spec.Sources)+1)
	for _, s := range p.spec.Sources {
		if u := strings.TrimSpace(s.URL); u != "" {
			sources = append(sources, protoURL{url: u, proto: strings.TrimSpace(s.Protocol)})
		}
	}
	if len(sources) == 0 && strings.TrimSpace(p.spec.URL) != "" {
		sources = append(sources, protoURL{url: strings.TrimSpace(p.spec.URL)})
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("provedor %s sem URLs configuradas", p.Name())
	}

	if p.fallback {
		var lastErr error
		for _, src := range sources {
			entries, err := fetchPlainLines(ctx, cl, src.url, p.Name(), src.proto)
			if err == nil && len(entries) > 0 {
				return entries, nil
			}
			if err != nil {
				lastErr = err
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("nenhum proxy obtido de %s", p.Name())
	}

	return fetchMultiPlain(ctx, cl, p.Name(), sources)
}

type geonodeJSONProvider struct {
	spec ProviderSpec
}

func (p *geonodeJSONProvider) Name() string { return p.spec.Name }

type geonodeItem struct {
	IP        string   `json:"ip"`
	Port      string   `json:"port"`
	Protocols []string `json:"protocols"`
}

type geonodeResponse struct {
	Data []geonodeItem `json:"data"`
}

func (p *geonodeJSONProvider) Fetch(ctx context.Context, cl *http.Client) ([]ProxyEntry, error) {
	pageLimit := p.spec.PageLimit
	if pageLimit <= 0 {
		pageLimit = 500
	}
	maxPages := p.spec.MaxPages
	if maxPages <= 0 {
		maxPages = 3
	}

	var entries []ProxyEntry
	for page := 1; page <= maxPages; page++ {
		apiURL := p.spec.URL
		if strings.Contains(apiURL, "%d") {
			apiURL = fmt.Sprintf(apiURL, pageLimit, page)
		}
		body, err := doFetch(ctx, cl, apiURL)
		if err != nil {
			if len(entries) > 0 {
				break
			}
			return nil, err
		}

		var resp geonodeResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			if len(entries) > 0 {
				break
			}
			return nil, fmt.Errorf("erro ao decodificar JSON de %s: %w", p.Name(), err)
		}

		for _, item := range resp.Data {
			proto := "http"
			if len(item.Protocols) > 0 && item.Protocols[0] != "" {
				proto = strings.ToLower(item.Protocols[0])
			}
			portInt, _ := strconv.Atoi(item.Port)
			if portInt == 4145 {
				continue
			}
			entries = append(entries, ProxyEntry{
				Proxy:    fmt.Sprintf("%s://%s:%s", proto, item.IP, item.Port),
				Protocol: proto,
				IP:       item.IP,
				Port:     portInt,
			})
		}

		if len(resp.Data) < pageLimit || !strings.Contains(p.spec.URL, "%d") {
			break
		}
	}
	return entries, nil
}

type vakhovJSONProvider struct {
	spec ProviderSpec
}

func (p *vakhovJSONProvider) Name() string { return p.spec.Name }

type vakhovItem struct {
	IP     string `json:"ip"`
	Port   string `json:"port"`
	HTTP   string `json:"http"`
	Socks4 string `json:"socks4"`
	Socks5 string `json:"socks5"`
}

func (p *vakhovJSONProvider) Fetch(ctx context.Context, cl *http.Client) ([]ProxyEntry, error) {
	body, err := doFetch(ctx, cl, p.spec.URL)
	if err != nil {
		return nil, fmt.Errorf("%s fetch falhou: %w", p.Name(), err)
	}

	var items []vakhovItem
	if err := json.Unmarshal(body, &items); err != nil {
		if fb := strings.TrimSpace(p.spec.FallbackURL); fb != "" {
			return fetchPlainLines(ctx, cl, fb, p.Name(), "")
		}
		return nil, fmt.Errorf("%s JSON inválido: %w", p.Name(), err)
	}

	var entries []ProxyEntry
	for _, item := range items {
		proto := "http"
		if item.Socks5 == "1" {
			proto = "socks5"
		} else if item.Socks4 == "1" {
			proto = "socks4"
		} else if item.HTTP == "1" {
			proto = "http"
		} else if item.Port == "4145" || item.Port == "1080" || item.Port == "1081" {
			proto = "socks5"
		}

		portInt, _ := strconv.Atoi(item.Port)
		if portInt == 4145 {
			continue
		}
		entries = append(entries, ProxyEntry{
			Proxy:    fmt.Sprintf("%s://%s:%s", proto, item.IP, item.Port),
			Protocol: proto,
			IP:       item.IP,
			Port:     portInt,
		})
	}
	return entries, nil
}

type protoURL struct {
	url   string
	proto string
}

func fetchMultiPlain(ctx context.Context, cl *http.Client, providerName string, sources []protoURL) ([]ProxyEntry, error) {
	var allEntries []ProxyEntry
	var lastErr error
	for _, src := range sources {
		entries, err := fetchPlainLines(ctx, cl, src.url, providerName, src.proto)
		if err != nil {
			lastErr = err
			continue
		}
		if len(entries) > 0 {
			allEntries = append(allEntries, entries...)
		}
	}
	if len(allEntries) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("nenhum proxy obtido de %s: %w", providerName, lastErr)
		}
		return nil, fmt.Errorf("nenhum proxy obtido de %s", providerName)
	}
	return allEntries, nil
}

// --- Funções Auxiliares de Fetch e Parsing ---

func doFetch(ctx context.Context, cl *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	httpx.CommonHeaders(req)

	httpClient := cl
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}

	return httpx.ReadBody(resp)
}

func fetchPlainLines(ctx context.Context, cl *http.Client, targetURL, providerName, defaultProto string) ([]ProxyEntry, error) {
	body, err := doFetch(ctx, cl, targetURL)
	if err != nil {
		return nil, fmt.Errorf("%s fetch falhou: %w", providerName, err)
	}

	lines := strings.Split(string(body), "\n")
	var entries []ProxyEntry
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) == 0 {
			continue
		}
		l = fields[0]
		if strings.HasPrefix(l, "#") {
			continue
		}

		proto := defaultProto
		if proto == "" {
			// Heurística de porta para listas brutas IP:Port
			if colonIdx := strings.LastIndex(l, ":"); colonIdx != -1 {
				pStr := l[colonIdx+1:]
				if pStr == "1080" || pStr == "1081" || pStr == "4145" || pStr == "9050" || pStr == "10000" {
					proto = "socks5"
				} else if pStr == "1082" || pStr == "11288" || pStr == "48606" {
					proto = "socks4"
				} else {
					proto = "http"
				}
			} else {
				proto = "http"
			}
		}
		rawProxy := l

		if strings.Contains(l, "://") {
			parts := strings.SplitN(l, "://", 2)
			proto = strings.ToLower(parts[0])
			rawProxy = l
		} else {
			rawProxy = proto + "://" + l
		}

		hostPort := strings.TrimPrefix(rawProxy, proto+"://")
		var port int
		var ip string
		if colonIdx := strings.LastIndex(hostPort, ":"); colonIdx != -1 {
			ip = hostPort[:colonIdx]
			port, _ = strconv.Atoi(hostPort[colonIdx+1:])
		} else {
			ip = hostPort
		}

		if port == 4145 {
			continue
		}

		entries = append(entries, ProxyEntry{
			Proxy:    rawProxy,
			Protocol: proto,
			IP:       ip,
			Port:     port,
		})
	}

	return entries, nil
}
