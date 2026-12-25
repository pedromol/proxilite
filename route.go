package proxilite

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Route representa uma rota de saída de proxy (HTTP/HTTPS/SOCKS4/SOCKS5).
type Route struct {
	Label    string
	ProxyURL *url.URL
}

// ParseRoute converte uma linha de proxy ("http://...", "socks5://...", JSON ProxyEntry, etc.) em uma Route.
func ParseRoute(raw string) (Route, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return Route{}, false
	}

	if strings.HasPrefix(raw, "{") {
		var entry ProxyEntry
		if err := json.Unmarshal([]byte(raw), &entry); err == nil && entry.Proxy != "" {
			raw = strings.TrimSpace(entry.Proxy)
		}
	}

	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Route{}, false
	}

	return Route{
		Label:    u.Redacted(),
		ProxyURL: u,
	}, true
}

// parseRoutesFromScanner extrai rotas únicas de um bufio.Scanner.
func parseRoutesFromScanner(scanner *bufio.Scanner) ([]Route, error) {
	var routes []Route
	seen := make(map[string]bool)

	for scanner.Scan() {
		r, ok := ParseRoute(scanner.Text())
		if !ok {
			continue
		}
		key := r.ProxyURL.String()
		if !seen[key] {
			seen[key] = true
			routes = append(routes, r)
		}
	}
	return routes, scanner.Err()
}

// LoadRoutesFromBytes decodifica rotas a partir de um slice de bytes em memória.
func LoadRoutesFromBytes(data []byte) ([]Route, error) {
	return parseRoutesFromScanner(bufio.NewScanner(bytes.NewReader(data)))
}

// LoadRoutesFromFile lê um arquivo de proxies (se existir) e retorna as rotas únicas.
func LoadRoutesFromFile(filePath string) ([]Route, error) {
	if filePath == "" {
		return nil, fmt.Errorf("caminho de arquivo de proxies não informado")
	}

	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseRoutesFromScanner(bufio.NewScanner(file))
}

// AppendRoutesToFile adiciona rotas únicas a um arquivo local sem sobrescrever as existentes.
func AppendRoutesToFile(filePath string, routes []Route) (int, error) {
	if filePath == "" || len(routes) == 0 {
		return 0, nil
	}

	existing, _ := LoadRoutesFromFile(filePath)
	seen := make(map[string]bool, len(existing))
	for _, r := range existing {
		seen[r.ProxyURL.String()] = true
	}

	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	added := 0
	for _, r := range routes {
		key := r.ProxyURL.String()
		if !seen[key] {
			seen[key] = true
			if _, err := fmt.Fprintf(file, "%s\n", key); err == nil {
				added++
			}
		}
	}
	return added, nil
}
