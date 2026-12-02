// Command ea-observer scans COPUR portfolio repositories for TOGAF ADM/BDAT alignment, backlogs, and guardrails.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/COPUR/enterprise-architecture-observer/internal/adm"
	"github.com/COPUR/enterprise-architecture-observer/internal/backlog"
	"github.com/COPUR/enterprise-architecture-observer/internal/guardrails"
	"github.com/COPUR/enterprise-architecture-observer/internal/web"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ea-observer <scan|serve> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	switch sub {
	case "scan":
		runScan(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected scan|serve)\n", sub)
		os.Exit(2)
	}
}

func defaultCVETimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("EA_OBSERVER_CVE_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return guardrails.DefaultCVETimeout
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	rootsFlag := fs.String("roots", "/Users/alicopur/Documents/GitHub", "Comma-separated repo parent directories (earlier takes precedence)")
	cachePrefix := fs.String("cache-prefix", "/Users/alicopur/.cache/ea-work/", "Optional prefix+<repo> checked before --roots")
	cveAPI := fs.String("cve-api", "http://127.0.0.1:28090", "Optional cvedetector HTTP API URL")
	cveTimeout := fs.Duration("cve-timeout", defaultCVETimeout(), "HTTP timeout per cvedetector scan call (or EA_OBSERVER_CVE_TIMEOUT)")
	outJSON := fs.String("out-json", "data/portfolio-status.json", "Output JSON path")
	outMD := fs.String("out-md", "docs/ENTERPRISE_STRATEGY_AND_STATUS.md", "Output Markdown strategy report path")
	_ = fs.Parse(args)

	roots := splitTrim(*rootsFlag)
	client := guardrails.NewHTTPClientWithTimeout(*cveTimeout)
	names := adm.TrackedRepos()

	summary := web.PortfolioSummary{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		ByCategory:  map[string]int{},
		ByADMPhase:  map[string]int{},
	}

	for _, name := range names {
		prof := adm.Classify(name)
		repoPath := resolveRepoDir(name, *cachePrefix, roots)
		snap := web.RepoSnapshot{
			Profile:    prof,
			LocalFound: repoPath != "",
		}
		if repoPath != "" {
			snap.Backlog = backlog.ParseRepo(name, repoPath)
			snap.Guardrails = guardrails.Check(name, repoPath, prof.ZeroPythonReq, *cveAPI, client)
		} else {
			snap.Backlog = backlog.RepoBacklog{RepoName: name}
			snap.Guardrails = guardrails.Report{
				RepoName:  name,
				CVEPassed: false,
				Notes:     []string{"Not present locally (fail-closed)"},
			}
		}

		summary.TotalRepos++
		if prof.ZeroPythonReq {
			summary.ZeroPythonRequired++
			if snap.Guardrails.ZeroPythonOK && snap.LocalFound {
				summary.ZeroPythonPassed++
			}
		}
		if snap.Guardrails.GitignoreGuardrail {
			summary.GitignorePassed++
		}
		if snap.Guardrails.CVEScanned {
			summary.CVEScannedCount++
			if snap.Guardrails.CVEPassed {
				summary.CVEPassedCount++
			}
		}
		summary.OpenBacklogItems += snap.Backlog.OpenCount
		summary.DoneBacklogItems += snap.Backlog.DoneCount
		summary.ByCategory[prof.Category]++
		summary.ByADMPhase[prof.ADMPhase]++
		summary.Repos = append(summary.Repos, snap)
	}

	summary.StrategyMarkdown = buildStrategyMarkdown(summary)
	mustWrite(*outMD, []byte(summary.StrategyMarkdown))
	rawJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal summary: %v\n", err)
		os.Exit(1)
	}
	mustWrite(*outJSON, append(rawJSON, '\n'))
	fmt.Printf("ea-observer scan complete: repos=%d zero_py=%d/%d cve_pass=%d/%d (scanned=%d) open_backlog=%d\n",
		summary.TotalRepos, summary.ZeroPythonPassed, summary.ZeroPythonRequired, summary.CVEPassedCount, summary.TotalRepos, summary.CVEScannedCount, summary.OpenBacklogItems)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:28095", "HTTP listen address")
	statusPath := fs.String("status", "data/portfolio-status.json", "Precomputed portfolio status JSON file")
	_ = fs.Parse(args)

	state, err := web.LoadFromFile(*statusPath)
	if err != nil {
		state = web.NewState(web.PortfolioSummary{
			GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
			ByCategory:       map[string]int{},
			ByADMPhase:       map[string]int{},
			StrategyMarkdown: "Run `ea-observer scan` first to populate data/portfolio-status.json.",
		})
	}
	h, err := web.Handler(state)
	if err != nil {
		fmt.Fprintf(os.Stderr, "web handler: %v\n", err)
		os.Exit(1)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Printf("ea-observer serving http://%s\n", *addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		os.Exit(1)
	}
}

func resolveRepoDir(name, cachePrefix string, roots []string) string {
	if cachePrefix != "" {
		cand := cachePrefix + name
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	for _, root := range roots {
		cand := filepath.Join(root, name)
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	return ""
}

func splitTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func mustWrite(path string, data []byte) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", dir, err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", path, err)
		os.Exit(1)
	}
}

func buildStrategyMarkdown(s web.PortfolioSummary) string {
	var b strings.Builder
	b.WriteString("# COPUR Enterprise Architecture Strategy & Portfolio Status\n\n")
	b.WriteString(fmt.Sprintf("- **Generated:** `%s`\n", s.GeneratedAt))
	b.WriteString(fmt.Sprintf("- **Tracked Repositories:** %d\n", s.TotalRepos))
	b.WriteString(fmt.Sprintf("- **Zero-Python Conformance (ADR-0021):** %d / %d PASS\n", s.ZeroPythonPassed, s.ZeroPythonRequired))
	b.WriteString(fmt.Sprintf("- **Container CVE Gate (Fail-Closed CRITICAL / KEV):** %d / %d PASS (`%d` scanned)\n", s.CVEPassedCount, s.TotalRepos, s.CVEScannedCount))
	b.WriteString(fmt.Sprintf("- **Gitignore Artifact Guardrails:** %d / %d PASS\n", s.GitignorePassed, s.TotalRepos))
	b.WriteString(fmt.Sprintf("- **Backlog Progress:** %d done, %d open\n\n", s.DoneBacklogItems, s.OpenBacklogItems))

	b.WriteString("## TOGAF ADM & BDAT Domain Portfolio\n\n")
	b.WriteString("| Repository | Domain | ADM Phase | BDAT | Target Stack | Zero-Python | CVE Gate | Backlog (Open/Done) |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, r := range s.Repos {
		py := "N/A"
		if r.Profile.ZeroPythonReq {
			if r.Guardrails.ZeroPythonOK && r.LocalFound {
				py = "PASS (0)"
			} else {
				py = fmt.Sprintf("FAIL (%d)", r.Guardrails.PythonFiles)
			}
		}
		cve := "FAIL (NOT SCANNED — fail-closed)"
		if r.Guardrails.CVEScanned {
			if r.Guardrails.CVEPassed {
				cve = fmt.Sprintf("PASS (0 CRIT, %d HIGH)", r.Guardrails.HighCount)
			} else {
				cve = fmt.Sprintf("FAIL (%d CRIT, %d KEV)", r.Guardrails.CriticalCount, r.Guardrails.KEVCount)
			}
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %d / %d |\n",
			r.Profile.Name, r.Profile.Domain, r.Profile.ADMPhase, r.Profile.BDATLayer, r.Profile.TargetStack, py, cve, r.Backlog.OpenCount, r.Backlog.DoneCount))
	}
	return b.String()
}
