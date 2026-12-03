package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
