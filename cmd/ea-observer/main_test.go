package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/COPUR/enterprise-architecture-observer/internal/guardrails"
	"github.com/COPUR/enterprise-architecture-observer/internal/web"
)

func TestSplitTrim(t *testing.T) {
	got := splitTrim(" /a , ,/b/c,  ")
	if len(got) != 2 || got[0] != "/a" || got[1] != "/b/c" {
		t.Fatalf("unexpected splitTrim result: %#v", got)
	}
}

func TestResolveRepoDirPrecedence(t *testing.T) {
	base := t.TempDir()
	cacheDir := filepath.Join(base, "cache-demo")
	rootDir := filepath.Join(base, "root")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "demo"), 0o750); err != nil {
		t.Fatal(err)
	}

	if got := resolveRepoDir("demo", filepath.Join(base, "cache-"), []string{rootDir}); got != cacheDir {
		t.Fatalf("expected cache precedence %q, got %q", cacheDir, got)
	}
	if got := resolveRepoDir("demo", "", []string{rootDir}); got != filepath.Join(rootDir, "demo") {
		t.Fatalf("expected root match, got %q", got)
	}
	if got := resolveRepoDir("missing", "", []string{rootDir}); got != "" {
		t.Fatalf("expected empty for missing repo, got %q", got)
	}
}

func TestRunScanWritesJSONAndMarkdown(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "enterprise-architecture-observer")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("/ea-observer\n# >>> COMPILE & RUNTIME ARTIFACTS GUARDRAILS >>>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "BACKLOG.md"), []byte("## Next\n- [x] Done item\n- [ ] Open item\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	outJSON := filepath.Join(outDir, "status.json")
	outMD := filepath.Join(outDir, "strategy.md")

	if err := runScan([]string{
		"--roots", root,
		"--cve-api", "",
		"--out-json", outJSON,
		"--out-md", outMD,
	}); err != nil {
		t.Fatalf("runScan failed: %v", err)
	}

	rawJSON, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatal(err)
	}
	var sum web.PortfolioSummary
	if err := json.Unmarshal(rawJSON, &sum); err != nil {
		t.Fatalf("invalid status json: %v", err)
	}
	if sum.TotalRepos == 0 || sum.OpenBacklogItems != 1 || sum.DoneBacklogItems != 1 || sum.GitignorePassed != 1 {
		t.Fatalf("unexpected scan summary: total=%d open=%d done=%d gitignore=%d",
			sum.TotalRepos, sum.OpenBacklogItems, sum.DoneBacklogItems, sum.GitignorePassed)
	}

	rawMD, err := os.ReadFile(outMD)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawMD), "# COPUR Enterprise Architecture Strategy & Portfolio Status") {
		t.Fatalf("missing markdown heading: %s", string(rawMD))
	}
}

func TestCollectSummaryDeterministicTimestamp(t *testing.T) {
	ts := time.Date(2026, 12, 3, 6, 0, 0, 0, time.UTC)
	sum := collectSummary([]string{"enterprise-architecture-observer"}, "", nil, "", nil, ts)
	if sum.GeneratedAt != "2026-12-03T06:00:00Z" || sum.TotalRepos != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestResolveGitHubToken(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "fallback-token")
	if got := resolveGitHubToken("GITHUB_TOKEN"); got != "fallback-token" {
		t.Fatalf("expected GH_TOKEN fallback, got %q", got)
	}
	if got := resolveGitHubToken(""); got != "fallback-token" {
		t.Fatalf("expected default env fallback, got %q", got)
	}
	t.Setenv("CUSTOM_GH_ENV", "custom-token")
	if got := resolveGitHubToken("CUSTOM_GH_ENV"); got != "custom-token" {
		t.Fatalf("expected custom env token, got %q", got)
	}
	if got := resolveGitHubToken("MISSING_CUSTOM_ENV"); got != "" {
		t.Fatalf("expected empty token for missing custom env, got %q", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func mockClient(h http.HandlerFunc) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h(rec, r)
			return rec.Result(), nil
		}),
	}
}

func TestRunScanWithDependabotAndCVEDetector(t *testing.T) {
	origFactory := newHTTPClient
	t.Cleanup(func() { newHTTPClient = origFactory })
	newHTTPClient = func() *http.Client {
		return mockClient(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Host == "cvedetector.local" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"passed": true,
					"summary": map[string]any{
						"images_total": 1,
						"high":         2,
					},
				})
				return
			}
			if strings.Contains(r.URL.Path, "/enterprise-architecture-observer/") {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{
						"number": 1,
						"state":  "open",
						"security_advisory": map[string]any{
							"ghsa_id":  "GHSA-test-0001",
							"severity": "critical",
							"summary":  "test alert",
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		})
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "enterprise-architecture-observer")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("# >>> COMPILE & RUNTIME ARTIFACTS GUARDRAILS >>>\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	outJSON := filepath.Join(outDir, "status.json")
	outMD := filepath.Join(outDir, "strategy.md")
	t.Setenv("TEST_GH_TOKEN", "unit-test-bearer")

	if err := runScan([]string{
		"--roots", root,
		"--cve-api", "http://cvedetector.local",
		"--github-mode", "rest",
		"--github-owner", "COPUR",
		"--github-token-env", "TEST_GH_TOKEN",
		"--github-rest-url", "https://api.github.local",
		"--out-json", outJSON,
		"--out-md", outMD,
	}); err != nil {
		t.Fatalf("runScan with dependabot failed: %v", err)
	}

	rawJSON, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatal(err)
	}
	var sum web.PortfolioSummary
	if err := json.Unmarshal(rawJSON, &sum); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if sum.DependabotScannedCount != sum.TotalRepos || sum.DependabotOpenAlerts != 1 || sum.DependabotCritical != 1 {
		t.Fatalf("unexpected dependabot totals: scanned=%d open=%d crit=%d", sum.DependabotScannedCount, sum.DependabotOpenAlerts, sum.DependabotCritical)
	}
	if sum.CVEScannedCount != 1 {
		t.Fatalf("expected 1 local repo CVE scanned, got %d", sum.CVEScannedCount)
	}

	rawMD, err := os.ReadFile(outMD)
	if err != nil {
		t.Fatal(err)
	}
	md := string(rawMD)
	if !strings.Contains(md, "GitHub Dependabot Open Alerts:") || !strings.Contains(md, "| Dependabot |") {
		t.Fatalf("expected Dependabot section and table column in markdown:\n%s", md)
	}
}

func TestRunScanValidationErrors(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	if err := runScan([]string{"--github-mode", "invalid"}); err == nil {
		t.Fatalf("expected error for invalid github-mode")
	}
	if err := runScan([]string{"--github-mode", "graphql"}); err == nil {
		t.Fatalf("expected error when token missing")
	}
	if err := runScan([]string{"--unknown-flag"}); err == nil {
		t.Fatalf("expected error for unknown flag")
	}
}

func TestCollectSummaryWithDependabotErrorAndCVEFail(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "cvedetector")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "bad.py"), []byte("x=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	client := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "cvedetector.local" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"passed": false,
				"summary": map[string]any{
					"critical":       2,
					"kev":            1,
					"blocking_count": 2,
				},
			})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"Dependabot alerts are disabled"}`))
	})

	ts := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	sum := collectSummaryWithOptions([]string{"cvedetector", "enterprise-architecture-observer"}, "", []string{root}, guardrails.Options{
		CVEAPI:     "http://cvedetector.local",
		HTTPClient: client,
		Context:    context.Background(),
		Dependabot: guardrails.DependabotConfig{
			Mode:        "rest",
			Owner:       "COPUR",
			Token:       "unit-test-bearer",
			RESTBaseURL: "https://api.github.local",
		},
	}, ts)

	if !strings.Contains(sum.StrategyMarkdown, "FAIL (2 CRIT, 1 KEV)") {
		t.Fatalf("expected CVE fail in markdown:\n%s", sum.StrategyMarkdown)
	}
	if !strings.Contains(sum.StrategyMarkdown, "| ERR |") {
		t.Fatalf("expected Dependabot ERR in markdown:\n%s", sum.StrategyMarkdown)
	}
}
