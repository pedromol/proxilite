# proxilite

Biblioteca Go para coleta, validação multi-protocolo, persistência e reciclagem de proxies livres com suporte nativo a Tor multicircuito ([torogo](https://github.com/pedromol/torogo)).

## Pacotes

- `github.com/pedromol/proxilite`: `Route`, `Harvester`, `HarvestWithOptions`, `Provider` (Proxifly + listas públicas), `ProbeFunc` (sonda customizável do serviço alvo) e `Hooks` (observabilidade opcional).
- `github.com/pedromol/proxilite/tor`: cliente Tor multicircuito em Go puro com banimento temporário de exit IPs e `http.RoundTripper` isolado.
- `github.com/pedromol/proxilite/validator`: validador concorrente de proxies HTTP, HTTPS, SOCKS4/4a e SOCKS5.
- `github.com/pedromol/proxilite/store`: persistência opcional em Redis/Godis via Sorted Sets com TTL para proxies válidos, descartados e exaustos.
- `github.com/pedromol/proxilite/httpx`: utilitários HTTP/headers comuns.
- `github.com/pedromol/proxilite/server` + `cmd/proxilite`: daemon standalone (HTTP/HTTPS `CONNECT` `:8080`, SOCKS5 `:1080` e Admin API `:8081`) com modos `pool`, `tor` (`torogo` nativo) e `hybrid`.

## Daemon / Sidecar (para projetos Python, Node, containers, etc.)

```bash
# Rodar localmente (HTTP proxy :8080, SOCKS5 :1080, Admin :8081)
go run ./cmd/proxilite -mode pool

# Ou modo 100% Tor nativo (torogo embutido, sem daemon tor externo)
go run ./cmd/proxilite -mode tor

# Docker
docker build -t proxilite .
docker run -p 8080:8080 -p 1080:1080 -p 8081:8081 -e PROXILITE_MODE=pool proxilite
```

Endpoints admin (`:8081`): `GET /health`, `GET /proxies`, `POST /proxies`, `POST /proxies/harvest`, `POST /rotate`.

## Uso rápido

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/pedromol/proxilite"
)

func main() {
	routes, err := proxilite.HarvestWithOptions(context.Background(), proxilite.HarvestOptions{
		OutputFile:     "proxies.txt",
		TargetCount:    15,
		HarvestWorkers: 3,
		Probe: func(ctx context.Context, proxyURL string) (alive bool, quotaExhausted bool, err error) {
			// Validação opcional contra o serviço alvo
			return true, false, nil
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Coletados %d proxies válidos\n", len(routes))
}
```
