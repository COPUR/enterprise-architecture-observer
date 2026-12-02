package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardAndJSONEndpointsWithCSP(t *testing.T) {
	st := NewState(PortfolioSummary{
		GeneratedAt:        "2026-12-02T00:00:00Z",
		TotalRepos:         1,
		ZeroPythonRequired: 1,
		ZeroPythonPassed:   1,
		ByCategory:         map[string]int{"governance": 1},
		ByADMPhase:         map[string]int{"Preliminary": 1},
		StrategyMarkdown:   "# Strategy",
	})
	h, err := Handler(st)
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/healthz", "/api/v1/status", "/api/v1/backlogs", "/api/v1/guardrails", "/api/v1/strategy", "/"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", path, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Fatalf("%s missing strict CSP: %q", path, csp)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil || hz["status"] != "ok" {
		t.Fatalf("unexpected healthz: %s %v", rec.Body.String(), err)
	}
}
