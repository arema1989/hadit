package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunWritesJSONAndFailsThreshold(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "urls.txt")
	if err := os.WriteFile(path, []byte("# comment\n"+server.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{path, "--min-score", "3"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"score": 2`) {
		t.Fatalf("stdout missing score: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), `"url":`) {
		t.Fatalf("stdout missing url: %s", stdout.String())
	}
}

func TestRunRejectsBadThreshold(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--min-score", "9", "urls.txt"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "min-score must be between") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
