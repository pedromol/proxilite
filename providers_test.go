package proxilite

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestProviders_ParseAndConfigurableTypes(t *testing.T) {
	ctx := context.Background()

	// 1. Geonode JSON
	geonodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"data": [
				{"ip": "1.2.3.4", "port": "8080", "protocols": ["http"]},
				{"ip": "5.6.7.8", "port": "1080", "protocols": ["socks5"]}
			]
		}`))
	}))
	defer geonodeSrv.Close()

	// 2. Vakhov JSON
	vakhovSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"ip": "9.9.9.9", "port": "1080", "socks5": "1"},
			{"ip": "8.8.8.8", "port": "8080", "http": "1"}
		]`))
	}))
	defer vakhovSrv.Close()

	// 3. Plain + Plain Fallback
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			w.WriteHeader(http.StatusInternalServerError)
		case "/v2":
			_, _ = w.Write([]byte("1.1.1.1:80\nsocks5://2.2.2.2:1080\n# comentário\n"))
		default:
			_, _ = w.Write([]byte("3.3.3.3:8080\n"))
		}
	}))
	defer plainSrv.Close()

	cfgJSON := `{
		"api_url": "https://example.invalid/api",
		"providers": [
			{"name": "geo", "type": "geonode_json", "url": "` + geonodeSrv.URL + `"},
			{"name": "vak", "type": "vakhov_json", "url": "` + vakhovSrv.URL + `"},
			{"name": "fb", "type": "plain_fallback", "sources": [
				{"url": "` + plainSrv.URL + `/v4"},
				{"url": "` + plainSrv.URL + `/v2", "protocol": "http"}
			]},
			{"name": "plain", "sources": [
				{"url": "` + plainSrv.URL + `/ok", "protocol": "http"}
			]}
		]
	}`

	cfg, err := LoadProviderConfigFromBytes([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("LoadProviderConfigFromBytes falhou: %v", err)
	}
	if cfg.APIURL != "https://example.invalid/api" {
		t.Fatalf("APIURL inesperada: %s", cfg.APIURL)
	}
	providers := cfg.BuildProviders()
	if len(providers) != 4 {
		t.Fatalf("esperava 4 provedores, obteve %d", len(providers))
	}

	geoEntries, err := providers[0].Fetch(ctx, geonodeSrv.Client())
	if err != nil || len(geoEntries) != 2 {
		t.Fatalf("geonode_json falhou: entries=%d err=%v", len(geoEntries), err)
	}

	vakEntries, err := providers[1].Fetch(ctx, vakhovSrv.Client())
	if err != nil || len(vakEntries) != 2 || vakEntries[0].Protocol != "socks5" {
		t.Fatalf("vakhov_json falhou: entries=%+v err=%v", vakEntries, err)
	}

	fbEntries, err := providers[2].Fetch(ctx, plainSrv.Client())
	if err != nil || len(fbEntries) != 2 {
		t.Fatalf("plain_fallback falhou: entries=%+v err=%v", fbEntries, err)
	}
	if fbEntries[0].Proxy != "http://1.1.1.1:80" || fbEntries[1].Proxy != "socks5://2.2.2.2:1080" {
		t.Fatalf("entradas inesperadas no fallback: %+v", fbEntries)
	}

	plainEntries, err := providers[3].Fetch(ctx, plainSrv.Client())
	if err != nil || len(plainEntries) != 1 || plainEntries[0].Proxy != "http://3.3.3.3:8080" {
		t.Fatalf("plain falhou: entries=%+v err=%v", plainEntries, err)
	}
}

func TestDefaultProviders_FromEnvAndEmptyByDefault(t *testing.T) {
	t.Setenv(EnvProvidersJSON, "")
	t.Setenv(EnvProvidersFile, "")

	if got := DefaultProviders(); len(got) != 0 {
		t.Fatalf("esperava 0 provedores sem configuração, obteve %d", len(got))
	}

	t.Setenv(EnvProvidersJSON, `[{"name":"custom","sources":[{"url":"https://example.invalid/list.txt","protocol":"http"}]}]`)
	got := DefaultProviders()
	if len(got) != 1 || got[0].Name() != "custom" {
		t.Fatalf("esperava 1 provedor 'custom' via env, obteve %+v", got)
	}
}

func TestLocalProvidersFileIfPresent(t *testing.T) {
	if _, err := os.Stat("providers.local.json"); os.IsNotExist(err) {
		t.Skip("providers.local.json não presente")
	}
	cfg, err := LoadProviderConfigFromFile("providers.local.json")
	if err != nil {
		t.Fatalf("erro ao carregar providers.local.json: %v", err)
	}
	providers := cfg.BuildProviders()
	if len(providers) != 30 {
		t.Fatalf("esperava 30 provedores no providers.local.json, obteve %d", len(providers))
	}
}

func TestFetchMultiPlain(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/socks5":
			_, _ = w.Write([]byte("10.0.0.1:1080\r\n10.0.0.2:1081\n"))
		case "/fail":
			w.WriteHeader(http.StatusNotFound)
		case "/http":
			_, _ = w.Write([]byte("10.0.0.3:8080\n"))
		}
	}))
	defer srv.Close()

	entries, err := fetchMultiPlain(ctx, srv.Client(), "multi-test", []protoURL{
		{srv.URL + "/socks5", "socks5"},
		{srv.URL + "/fail", "socks4"},
		{srv.URL + "/http", "http"},
	})
	if err != nil {
		t.Fatalf("fetchMultiPlain falhou: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("esperava 3 entradas, obteve %d", len(entries))
	}
	if entries[0].Proxy != "socks5://10.0.0.1:1080" || entries[2].Proxy != "http://10.0.0.3:8080" {
		t.Errorf("entradas inesperadas: %+v", entries)
	}
}
