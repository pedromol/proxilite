package proxilite

import (
	"os"
	"path/filepath"
	"testing"

)

func TestParseRoute(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		valid   bool
		wantURL string
	}{
		{
			name:    "IP and port without scheme",
			input:   "1.2.3.4:8080",
			valid:   true,
			wantURL: "http://1.2.3.4:8080",
		},
		{
			name:    "HTTP URL",
			input:   "http://user:pass@1.2.3.4:8080",
			valid:   true,
			wantURL: "http://user:pass@1.2.3.4:8080",
		},
		{
			name:    "SOCKS5 URL",
			input:   "socks5://10.0.0.1:1080",
			valid:   true,
			wantURL: "socks5://10.0.0.1:1080",
		},
		{
			name:    "JSON entry",
			input:   `{"proxy": "http://5.6.7.8:3128"}`,
			valid:   true,
			wantURL: "http://5.6.7.8:3128",
		},
		{
			name:  "Comment line",
			input: "# this is a comment",
			valid: false,
		},
		{
			name:  "Empty line",
			input: "   ",
			valid: false,
		},
		{
			name:  "Invalid URL without host",
			input: "http://",
			valid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			route, ok := ParseRoute(tt.input)
			if ok != tt.valid {
				t.Fatalf("expected valid=%v, got %v", tt.valid, ok)
			}
			if tt.valid && route.ProxyURL.String() != tt.wantURL {
				t.Errorf("expected URL %s, got %s", tt.wantURL, route.ProxyURL.String())
			}
		})
	}
}

func TestLoadRoutesFromBytes(t *testing.T) {
	data := []byte(`
# proxies list
http://1.1.1.1:8080
socks5://2.2.2.2:1080
http://1.1.1.1:8080
invalid line
{"proxy": "http://3.3.3.3:8080"}
`)

	routes, err := LoadRoutesFromBytes(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(routes) != 3 {
		t.Fatalf("expected 3 unique routes, got %d", len(routes))
	}
}

func TestLoadRoutesFromFile(t *testing.T) {
	// Empty path
	_, err := LoadRoutesFromFile("")
	if err == nil {
		t.Error("expected error for empty path")
	}

	// Non-existent path
	_, err = LoadRoutesFromFile("/nonexistent/file/path/proxies.txt")
	if err == nil {
		t.Error("expected error for non-existent file")
	}

	// Valid temp file
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "proxies.txt")
	content := "http://10.1.1.1:8080\nhttp://10.2.2.2:8080\n"
	if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}

	routes, err := LoadRoutesFromFile(filePath)
	if err != nil {
		t.Fatalf("unexpected error loading routes: %v", err)
	}
	if len(routes) != 2 {
		t.Errorf("expected 2 routes, got %d", len(routes))
	}
}

func TestAppendRoutesToFile(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "sub", "proxies.txt")

	r1, _ := ParseRoute("http://1.1.1.1:8080")
	r2, _ := ParseRoute("http://2.2.2.2:8080")

	// Append initial 2 routes
	n, err := AppendRoutesToFile(filePath, []Route{r1, r2})
	if err != nil {
		t.Fatalf("unexpected error on first append: %v", err)
	}
	if n != 2 {
		t.Errorf("expected 2 added, got %d", n)
	}

	// Append again with 1 duplicate and 1 new
	r3, _ := ParseRoute("http://3.3.3.3:8080")
	n, err = AppendRoutesToFile(filePath, []Route{r1, r3})
	if err != nil {
		t.Fatalf("unexpected error on second append: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 added (deduplicated), got %d", n)
	}

	// Check total in file
	loaded, err := LoadRoutesFromFile(filePath)
	if err != nil {
		t.Fatalf("failed to reload file: %v", err)
	}
	if len(loaded) != 3 {
		t.Errorf("expected 3 total routes in file, got %d", len(loaded))
	}
}
