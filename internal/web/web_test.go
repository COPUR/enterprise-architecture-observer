package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/COPUR/enterprise-architecture-observer/internal/backlog"
	"github.com/COPUR/enterprise-architecture-observer/internal/guardrails"
)

func TestDashboardAndJSONEndpointsWithCSP(t *testing.T) {
	st := NewState(PortfolioSummary{
		GeneratedAt:            "2026-12-02T00:00:00Z",
		TotalRepos:             1,
		ZeroPythonRequired:     1,
		ZeroPythonPassed:       1,
		DependabotScannedCount: 1,
		DependabotOpenAlerts:   2,
		DependabotCritical:     1,
		DependabotHigh:         1,
		ByCategory:             map[string]int{"governance": 1},
		ByADMPhase:             map[string]int{"Preliminary": 1},
		StrategyMarkdown:       "# Strategy",
		Repos: []RepoSnapshot{
			{
				Backlog: backlog.RepoBacklog{RepoName: "demo", Files: []string{"BACKLOG.md"}, OpenCount: 1},
				Guardrails: guardrails.Report{
					RepoName:   "demo",
					Dependabot: &guardrails.DependabotSummary{Checked: true, Source: "graphql", OpenTotal: 2, Critical: 1, High: 1},
				},
			},
		},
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

	gRec := httptest.NewRecorder()
	h.ServeHTTP(gRec, httptest.NewRequest(http.MethodGet, "/api/v1/guardrails", nil))
	var gResp map[string]any
	if err := json.Unmarshal(gRec.Body.Bytes(), &gResp); err != nil {
		t.Fatalf("invalid guardrails json: %v", err)
	}
	if gResp["dependabot_open_alerts"] != float64(2) || gResp["dependabot_critical"] != float64(1) {
		t.Fatalf("unexpected guardrails dependabot fields: %+v", gResp)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "status.json")
	if err := os.WriteFile(validPath, []byte(`{"generated_at":"2026-12-03T00:00:00Z","total_repos":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := LoadFromFile(validPath)
	if err != nil || st.Snapshot().TotalRepos != 3 {
		t.Fatalf("LoadFromFile valid failed: err=%v snap=%+v", err, st)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{not-json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(badPath); err == nil {
		t.Fatalf("expected error on invalid json")
	}
	if _, err := LoadFromFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatalf("expected error on missing file")
	}
}
