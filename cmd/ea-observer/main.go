// Command ea-observer scans COPUR portfolio repositories for TOGAF ADM/BDAT alignment, backlogs, and guardrails.
package main

import (
	"context"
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
	switch os.Args[1] {
	case "scan":
		if err := runScan(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "scan: %v\n", err)
			os.Exit(1)
		}
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "serve: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected scan|serve)\n", os.Args[1])
		os.Exit(2)
	}
}

func defaultRoots() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "."
	}
	return filepath.Join(home, "Documents", "GitHub")
}

var newHTTPClient = guardrails.NewHTTPClient

func resolveGitHubToken(envName string) string {
	name := strings.TrimSpace(envName)
	if name == "" {
		name = "GITHUB_TOKEN"
	}
	if tok := strings.TrimSpace(os.Getenv(name)); tok != "" {
		return tok
	}
	if name == "GITHUB_TOKEN" {
		return strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	return ""
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	rootsFlag := fs.String("roots", defaultRoots(), "Comma-separated repo parent directories (earlier takes precedence)")
	cachePrefix := fs.String("cache-prefix", "", "Optional prefix+<repo> checked before --roots")
	cveAPI := fs.String("cve-api", "http://127.0.0.1:28090", "Optional cvedetector HTTP API URL")
	githubMode := fs.String("github-mode", "off", "Optional GitHub Dependabot open-alert ingestion mode (off|auto|graphql|rest)")
	githubOwner := fs.String("github-owner", "COPUR", "GitHub organization or user owning tracked repositories")
	githubTokenEnv := fs.String("github-token-env", "GITHUB_TOKEN", "Environment variable name containing the GitHub token")
	githubGraphQLURL := fs.String("github-graphql-url", "https://api.github.com/graphql", "GitHub GraphQL API endpoint URL")
	githubRESTURL := fs.String("github-rest-url", "https://api.github.com", "GitHub REST API base URL")
	outJSON := fs.String("out-json", "data/portfolio-status.json", "Output JSON path")
	outMD := fs.String("out-md", "docs/ENTERPRISE_STRATEGY_AND_STATUS.md", "Output Markdown strategy report path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	depCfg := guardrails.DependabotConfig{
		Mode:        *githubMode,
		Owner:       *githubOwner,
		GraphQLURL:  *githubGraphQLURL,
		RESTBaseURL: *githubRESTURL,
	}
	if depCfg.Enabled() {
		depCfg.Token = resolveGitHubToken(*githubTokenEnv)
	}
	if err := depCfg.Validate(); err != nil {
		return err
	}

	roots := splitTrim(*rootsFlag)
	var client *http.Client
	if strings.TrimSpace(*cveAPI) != "" || depCfg.Enabled() {
		client = newHTTPClient()
	}

	summary := collectSummaryWithOptions(adm.TrackedRepos(), *cachePrefix, roots, guardrails.Options{
		CVEAPI:     *cveAPI,
		HTTPClient: client,
		Dependabot: depCfg,
		Context:    context.Background(),
	}, time.Now().UTC())
	if err := writeFileWithDir(*outMD, []byte(summary.StrategyMarkdown)); err != nil {
		return err
	}
	rawJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal summary: %w", err)
	}
	if err := writeFileWithDir(*outJSON, append(rawJSON, '\n')); err != nil {
		return err
	}
	if summary.DependabotScannedCount > 0 {
		fmt.Printf("ea-observer scan complete: repos=%d zero_py=%d/%d cve_pass=%d/%d dependabot_open=%d (crit=%d) open_backlog=%d\n",
			summary.TotalRepos, summary.ZeroPythonPassed, summary.ZeroPythonRequired, summary.CVEPassedCount, summary.TotalRepos,
			summary.DependabotOpenAlerts, summary.DependabotCritical, summary.OpenBacklogItems)
		return nil
	}
	fmt.Printf("ea-observer scan complete: repos=%d zero_py=%d/%d cve_pass=%d/%d open_backlog=%d\n",
		summary.TotalRepos, summary.ZeroPythonPassed, summary.ZeroPythonRequired, summary.CVEPassedCount, summary.TotalRepos, summary.OpenBacklogItems)
	return nil
}

func collectSummary(names []string, cachePrefix string, roots []string, cveAPI string, client *http.Client, now time.Time) web.PortfolioSummary {
	return collectSummaryWithOptions(names, cachePrefix, roots, guardrails.Options{
		CVEAPI:     cveAPI,
		HTTPClient: client,
	}, now)
}

func collectSummaryWithOptions(names []string, cachePrefix string, roots []string, opts guardrails.Options, now time.Time) web.PortfolioSummary {
	summary := web.PortfolioSummary{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		ByCategory:  map[string]int{},
		ByADMPhase:  map[string]int{},
	}

	for _, name := range names {
		prof := adm.Classify(name)
		repoPath := resolveRepoDir(name, cachePrefix, roots)
		snap := web.RepoSnapshot{
			Profile:    prof,
			LocalFound: repoPath != "",
		}
		if repoPath != "" {
			snap.Backlog = backlog.ParseRepo(name, repoPath)
			snap.Guardrails = guardrails.CheckWithOptions(name, repoPath, prof.ZeroPythonReq, opts)
		} else {
			snap.Backlog = backlog.RepoBacklog{RepoName: name}
			snap.Guardrails = guardrails.Report{
				RepoName:     name,
				ZeroPythonOK: !prof.ZeroPythonReq,
				Notes:        []string{"Not present locally"},
			}
			if opts.Dependabot.Enabled() {
				guardrails.AttachDependabot(&snap.Guardrails, guardrails.FetchDependabotAlerts(opts.Context, name, opts.Dependabot, opts.HTTPClient))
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
		}
		if snap.Guardrails.CVEPassed {
			summary.CVEPassedCount++
		}
		if dep := snap.Guardrails.Dependabot; dep != nil && dep.Checked {
			summary.DependabotScannedCount++
			summary.DependabotOpenAlerts += dep.OpenTotal
			summary.DependabotCritical += dep.Critical
			summary.DependabotHigh += dep.High
		}
		summary.OpenBacklogItems += snap.Backlog.OpenCount
		summary.DoneBacklogItems += snap.Backlog.DoneCount
		summary.ByCategory[prof.Category]++
		summary.ByADMPhase[prof.ADMPhase]++
		summary.Repos = append(summary.Repos, snap)
	}

	summary.StrategyMarkdown = buildStrategyMarkdown(summary)
	return summary
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:28095", "HTTP listen address")
	statusPath := fs.String("status", "data/portfolio-status.json", "Precomputed portfolio status JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}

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
		return fmt.Errorf("web handler: %w", err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Printf("ea-observer serving http://%s\n", *addr)
	return srv.ListenAndServe()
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

func writeFileWithDir(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func buildStrategyMarkdown(s web.PortfolioSummary) string {
	hasDependabot := s.DependabotScannedCount > 0
	if !hasDependabot {
		for _, r := range s.Repos {
			if r.Guardrails.Dependabot != nil {
				hasDependabot = true
				break
			}
		}
	}

	var b strings.Builder
	b.WriteString("# COPUR Enterprise Architecture Strategy & Portfolio Status\n\n")
	b.WriteString(fmt.Sprintf("- **Generated:** `%s`\n", s.GeneratedAt))
	b.WriteString(fmt.Sprintf("- **Tracked Repositories:** %d\n", s.TotalRepos))
	b.WriteString(fmt.Sprintf("- **Zero-Python Conformance (ADR-0021):** %d / %d PASS\n", s.ZeroPythonPassed, s.ZeroPythonRequired))
	b.WriteString(fmt.Sprintf("- **Container CVE Gate (CRITICAL / KEV):** %d / %d PASS\n", s.CVEPassedCount, s.TotalRepos))
	if hasDependabot {
		b.WriteString(fmt.Sprintf("- **GitHub Dependabot Open Alerts:** %d open (%d CRIT, %d HIGH) across %d / %d repos\n",
			s.DependabotOpenAlerts, s.DependabotCritical, s.DependabotHigh, s.DependabotScannedCount, s.TotalRepos))
	}
	b.WriteString(fmt.Sprintf("- **Gitignore Artifact Guardrails:** %d / %d PASS\n", s.GitignorePassed, s.TotalRepos))
	b.WriteString(fmt.Sprintf("- **Backlog Progress:** %d done, %d open\n\n", s.DoneBacklogItems, s.OpenBacklogItems))

	b.WriteString("## TOGAF ADM & BDAT Domain Portfolio\n\n")
	if hasDependabot {
		b.WriteString("| Repository | Domain | ADM Phase | BDAT | Target Stack | Zero-Python | CVE Gate | Dependabot | Backlog (Open/Done) |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	} else {
		b.WriteString("| Repository | Domain | ADM Phase | BDAT | Target Stack | Zero-Python | CVE Gate | Backlog (Open/Done) |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|\n")
	}
	for _, r := range s.Repos {
		py := "N/A"
		if r.Profile.ZeroPythonReq {
			if r.Guardrails.ZeroPythonOK && r.LocalFound {
				py = "PASS (0)"
			} else {
				py = fmt.Sprintf("FAIL (%d)", r.Guardrails.PythonFiles)
			}
		}
		cve := "N/A"
		if r.Guardrails.CVEScanned {
			if r.Guardrails.CVEPassed {
				cve = fmt.Sprintf("PASS (0 CRIT, %d HIGH)", r.Guardrails.HighCount)
			} else {
				cve = fmt.Sprintf("FAIL (%d CRIT, %d KEV)", r.Guardrails.CriticalCount, r.Guardrails.KEVCount)
			}
		} else if r.LocalFound && r.Guardrails.CVEPassed {
			cve = "PASS (0 CRIT, 0 HIGH)"
		}
		if hasDependabot {
			dep := "N/A"
			if d := r.Guardrails.Dependabot; d != nil {
				switch {
				case d.Error != "":
					dep = "ERR"
				case d.Checked:
					dep = fmt.Sprintf("%d open (%d CRIT, %d HIGH)", d.OpenTotal, d.Critical, d.High)
				}
			}
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s | %d / %d |\n",
				r.Profile.Name, r.Profile.Domain, r.Profile.ADMPhase, r.Profile.BDATLayer, r.Profile.TargetStack, py, cve, dep, r.Backlog.OpenCount, r.Backlog.DoneCount))
		} else {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %d / %d |\n",
				r.Profile.Name, r.Profile.Domain, r.Profile.ADMPhase, r.Profile.BDATLayer, r.Profile.TargetStack, py, cve, r.Backlog.OpenCount, r.Backlog.DoneCount))
		}
	}
	return b.String()
}
