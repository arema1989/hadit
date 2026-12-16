package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckScoresPresentHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	report := Check(context.Background(), server.Client(), server.URL)
	if report.Score != 3 {
		t.Fatalf("score = %d, want 3", report.Score)
	}
	if report.Grade != "C" {
		t.Fatalf("grade = %q, want C", report.Grade)
	}
	if report.Error != "" {
		t.Fatalf("unexpected error: %s", report.Error)
	}
	for _, finding := range report.Findings {
		if finding.Header == "X-Frame-Options" && finding.Present {
			t.Fatalf("X-Frame-Options should be missing")
		}
	}
}

func TestCheckReportsRequestError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := server.URL
	server.Close()

	report := Check(context.Background(), server.Client(), url)
	if report.Error == "" {
		t.Fatal("expected request error")
	}
	if report.Score != 0 || report.Grade != "F" {
		t.Fatalf("score/grade = %d/%s, want 0/F", report.Score, report.Grade)
	}
}

func TestCheckRejectsUnsupportedScheme(t *testing.T) {
	report := Check(context.Background(), http.DefaultClient, "ftp://files.internal/list")
	if report.Error != "unsupported scheme" {
		t.Fatalf("error = %q, want unsupported scheme", report.Error)
	}
}

func TestGradeBoundaries(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{0, "F"},
		{1, "E"},
		{2, "D"},
		{3, "C"},
		{4, "B"},
		{5, "A"},
		{6, "A"},
	}
	for _, tc := range cases {
		if got := Grade(tc.score); got != tc.want {
			t.Errorf("Grade(%d) = %q, want %q", tc.score, got, tc.want)
		}
	}
}
