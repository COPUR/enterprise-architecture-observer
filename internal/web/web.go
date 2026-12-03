// Package web serves the embedded CSP-safe Enterprise Architecture Observer dashboard and JSON APIs.
package web

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"sync"

	"github.com/COPUR/enterprise-architecture-observer/internal/adm"
	"github.com/COPUR/enterprise-architecture-observer/internal/backlog"
	"github.com/COPUR/enterprise-architecture-observer/internal/guardrails"
)

//go:embed static/*
var staticFS embed.FS

// RepoSnapshot combines ADM classification, backlog counts, and guardrail state for one repository.
type RepoSnapshot struct {
	Profile    adm.RepoProfile     `json:"profile"`
	Backlog    backlog.RepoBacklog `json:"backlog"`
	Guardrails guardrails.Report   `json:"guardrails"`
	LocalFound bool                `json:"local_found"`
}

// PortfolioSummary aggregates executive strategy and compliance KPIs.
type PortfolioSummary struct {
	GeneratedAt            string         `json:"generated_at"`
	TotalRepos             int            `json:"total_repos"`
	ZeroPythonRequired     int            `json:"zero_python_required"`
	ZeroPythonPassed       int            `json:"zero_python_passed"`
	GitignorePassed        int            `json:"gitignore_passed"`
	CVEScannedCount        int            `json:"cve_scanned_count"`
	CVEPassedCount         int            `json:"cve_passed_count"`
	DependabotScannedCount int            `json:"dependabot_scanned_count,omitempty"`
	DependabotOpenAlerts   int            `json:"dependabot_open_alerts,omitempty"`
	DependabotCritical     int            `json:"dependabot_critical,omitempty"`
	DependabotHigh         int            `json:"dependabot_high,omitempty"`
	OpenBacklogItems       int            `json:"open_backlog_items"`
	DoneBacklogItems       int            `json:"done_backlog_items"`
	ByCategory             map[string]int `json:"by_category"`
	ByADMPhase             map[string]int `json:"by_adm_phase"`
	StrategyMarkdown       string         `json:"strategy_markdown,omitempty"`
	Repos                  []RepoSnapshot `json:"repos"`
}

// State holds the thread-safe active portfolio snapshot served by HTTP handlers.
type State struct {
	mu       sync.RWMutex
	snapshot PortfolioSummary
}

// NewState initializes State from a computed PortfolioSummary.
func NewState(initial PortfolioSummary) *State {
	return &State{snapshot: initial}
}

// LoadFromFile loads a precomputed portfolio-status.json file into State.
func LoadFromFile(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sum PortfolioSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		return nil, err
	}
	return NewState(sum), nil
}

// Snapshot returns a safe copy of the current portfolio summary.
func (s *State) Snapshot() PortfolioSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot
}

// Handler returns the HTTP router with strict Content-Security-Policy headers.
func Handler(state *State) (http.Handler, error) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		snap := state.Snapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"total_repos": snap.TotalRepos,
			"generated":   snap.GeneratedAt,
		})
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, state.Snapshot())
	})
	mux.HandleFunc("GET /api/v1/backlogs", func(w http.ResponseWriter, _ *http.Request) {
		snap := state.Snapshot()
		rows := make([]backlog.RepoBacklog, 0, len(snap.Repos))
		for _, r := range snap.Repos {
			if len(r.Backlog.Files) > 0 {
				rows = append(rows, r.Backlog)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"open_items": snap.OpenBacklogItems,
			"done_items": snap.DoneBacklogItems,
			"repos":      rows,
		})
	})
	mux.HandleFunc("GET /api/v1/guardrails", func(w http.ResponseWriter, _ *http.Request) {
		snap := state.Snapshot()
		rows := make([]guardrails.Report, 0, len(snap.Repos))
		for _, r := range snap.Repos {
			rows = append(rows, r.Guardrails)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"zero_python_required":   snap.ZeroPythonRequired,
			"zero_python_passed":     snap.ZeroPythonPassed,
			"gitignore_passed":       snap.GitignorePassed,
			"cve_passed":             snap.CVEPassedCount,
			"dependabot_scanned":     snap.DependabotScannedCount,
			"dependabot_open_alerts": snap.DependabotOpenAlerts,
			"dependabot_critical":    snap.DependabotCritical,
			"dependabot_high":        snap.DependabotHigh,
			"reports":                rows,
		})
	})
	mux.HandleFunc("GET /api/v1/strategy", func(w http.ResponseWriter, _ *http.Request) {
		snap := state.Snapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"generated_at": snap.GeneratedAt,
			"by_category":  snap.ByCategory,
			"by_adm_phase": snap.ByADMPhase,
			"markdown":     snap.StrategyMarkdown,
		})
	})
	mux.Handle("/", http.FileServer(http.FS(sub)))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	}), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
