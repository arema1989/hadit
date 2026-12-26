package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBlankHeaderIsMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "   ")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	report := Check(context.Background(), server.Client(), server.URL)
	for _, finding := range report.Findings {
		if finding.Header == "X-Frame-Options" {
			if finding.Present {
				t.Fatal("blank header counted as present")
			}
			return
		}
	}
	t.Fatal("X-Frame-Options finding not found")
}
