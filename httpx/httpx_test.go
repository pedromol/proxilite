package httpx

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommonHeaders(t *testing.T) {
	req, err := http.NewRequest("GET", "http://example.com", nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	prevBase := BaseURL
	BaseURL = "https://example.invalid"
	defer func() { BaseURL = prevBase }()

	CommonHeaders(req)

	expectedHeaders := map[string]string{
		"Accept":          "application/json, text/plain, */*",
		"Accept-Language": "en-US,en;q=0.5",
		"Accept-Encoding": "gzip",
		"x-platform":      "web",
		"x-version":       "999.0.0",
		"x-language":      "en",
		"Origin":          BaseURL,
		"DNT":             "1",
		"Sec-GPC":         "1",
		"Connection":      "keep-alive",
		"Referer":         BaseURL,
		"Cookie":          "NEXT_LOCALE=en",
		"Sec-Fetch-Dest":  "empty",
		"Sec-Fetch-Mode":  "cors",
		"Sec-Fetch-Site":  "same-origin",
	}

	for key, value := range expectedHeaders {
		if got := req.Header.Get(key); got != value {
			t.Errorf("Header %q = %q; want %q", key, got, value)
		}
	}

	if req.Header.Get("User-Agent") == "" {
		t.Error("User-Agent header should be set")
	}
}

func TestReadBody(t *testing.T) {
	t.Run("Plain Body", func(t *testing.T) {
		bodyContent := "Hello, World!"
		resp := &http.Response{
			Body:   io.NopCloser(strings.NewReader(bodyContent)),
			Header: make(http.Header),
		}

		got, err := ReadBody(resp)
		if err != nil {
			t.Fatalf("ReadBody failed: %v", err)
		}

		if string(got) != bodyContent {
			t.Errorf("ReadBody = %q; want %q", string(got), bodyContent)
		}
	})

	t.Run("Gzip Body", func(t *testing.T) {
		bodyContent := "Hello, Compressed World!"
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write([]byte(bodyContent)); err != nil {
			t.Fatalf("Failed to write gzip: %v", err)
		}
		gz.Close()

		resp := &http.Response{
			Body:   io.NopCloser(&buf),
			Header: make(http.Header),
		}
		resp.Header.Set("Content-Encoding", "gzip")

		got, err := ReadBody(resp)
		if err != nil {
			t.Fatalf("ReadBody failed: %v", err)
		}

		if string(got) != bodyContent {
			t.Errorf("ReadBody = %q; want %q", string(got), bodyContent)
		}
	})
}

func TestDownloadFile(t *testing.T) {
	// Create a temporary directory for the downloaded file
	tmpDir, err := os.MkdirTemp("", "httpx_test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	filePath := filepath.Join(tmpDir, "test_file.txt")
	fileContent := "This is a test file download."

	// Create a test server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(fileContent))
	}))
	defer server.Close()

	client := server.Client()

	// Test successful download
	err = DownloadFile(client, server.URL, filePath)
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}

	// Verify file content
	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("Failed to read downloaded file: %v", err)
	}

	if string(content) != fileContent {
		t.Errorf("File content = %q; want %q", string(content), fileContent)
	}

	// Test download failure (non-200 status)
	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("Not Found"))
	}))
	defer errorServer.Close()

	err = DownloadFile(client, errorServer.URL, filePath)
	if err == nil {
		t.Error("DownloadFile should have failed for non-200 status")
	} else {
		if !strings.Contains(err.Error(), "download status=404") {
			t.Errorf("Unexpected error message: %v", err)
		}
	}
}

func TestRandomUA(t *testing.T) {
	ua1 := RandomUA()
	if ua1 == "" {
		t.Error("RandomUA returned empty string")
	}

	ua2 := RandomUA()
	if ua2 == "" {
		t.Error("RandomUA returned empty string")
	}
}
