// Package guardrails evaluates Zero-Python compliance, artifact .gitignore blocks, live cvedetector status,
// and optional GitHub Dependabot open vulnerability alerts.
package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const gitignoreMarker = "# >>> COMPILE & RUNTIME ARTIFACTS GUARDRAILS >>>"

// Options configures optional remote security telemetry checked alongside local repository guardrails.
type Options struct {
	CVEAPI     string
	HTTPClient *http.Client
	Dependabot DependabotConfig
	Context    context.Context
}

// Report summarizes security and engineering guardrail checks for one repository.
type Report struct {
	RepoName           string             `json:"repo_name"`
	PythonFiles        int                `json:"python_files"`
	ZeroPythonOK       bool               `json:"zero_python_ok"`
	GitignoreGuardrail bool               `json:"gitignore_guardrail"`
	CVEScanned         bool               `json:"cve_scanned"`
	CVEPassed          bool               `json:"cve_passed"`
	ImagesTotal        int                `json:"images_total"`
	CriticalCount      int                `json:"critical_count"`
	HighCount          int                `json:"high_count"`
	KEVCount           int                `json:"kev_count"`
	BlockingCount      int                `json:"blocking_count"`
	Dependabot         *DependabotSummary `json:"dependabot,omitempty"`
	Notes              []string           `json:"notes,omitempty"`
}

type cveAPIResponse struct {
	Passed  bool `json:"passed"`
	Summary struct {
		ImagesTotal   int `json:"images_total"`
		Critical      int `json:"critical"`
		High          int `json:"high"`
		KEV           int `json:"kev"`
		BlockingCount int `json:"blocking_count"`
	} `json:"summary"`
}

// Check evaluates local hygiene and optionally calls the cvedetector HTTP API.
func Check(repoName, repoPath string, zeroPythonReq bool, cveAPI string, client *http.Client) Report {
	return CheckWithOptions(repoName, repoPath, zeroPythonReq, Options{
		CVEAPI:     cveAPI,
		HTTPClient: client,
	})
}

// CheckWithOptions evaluates local hygiene, optional cvedetector scans, and optional GitHub Dependabot open alerts.
func CheckWithOptions(repoName, repoPath string, zeroPythonReq bool, opts Options) Report {
	rep := Report{RepoName: repoName, CVEPassed: true}

	if gi, err := os.ReadFile(filepath.Join(repoPath, ".gitignore")); err == nil {
		rep.GitignoreGuardrail = strings.Contains(string(gi), gitignoreMarker)
	}

	_ = filepath.WalkDir(repoPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "target", "build", ".gradle", ".venv", "venv":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".py") {
			rep.PythonFiles++
		}
		return nil
	})
	rep.ZeroPythonOK = !zeroPythonReq || rep.PythonFiles == 0

	if opts.CVEAPI != "" && opts.HTTPClient != nil {
		payload, _ := json.Marshal(map[string]any{
			"repo_path": repoPath,
			"fail_on":   []string{"CRITICAL", "KEV"},
		})
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(opts.CVEAPI, "/")+"/api/v1/scan", bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			resp, err := opts.HTTPClient.Do(req)
			if err == nil {
				defer resp.Body.Close()
				var parsed cveAPIResponse
				if json.NewDecoder(resp.Body).Decode(&parsed) == nil {
					rep.CVEScanned = true
					rep.CVEPassed = parsed.Passed
					rep.ImagesTotal = parsed.Summary.ImagesTotal
					rep.CriticalCount = parsed.Summary.Critical
					rep.HighCount = parsed.Summary.High
					rep.KEVCount = parsed.Summary.KEV
					rep.BlockingCount = parsed.Summary.BlockingCount
				}
			}
		}
	}
	if !rep.ZeroPythonOK {
		rep.Notes = append(rep.Notes, "Zero-Python violation: .py files remain")
	}
	if !rep.GitignoreGuardrail {
		rep.Notes = append(rep.Notes, "Missing artifact guardrail block in .gitignore")
	}
	if rep.CVEScanned && !rep.CVEPassed {
		rep.Notes = append(rep.Notes, "Blocking CRITICAL/KEV container CVEs detected")
	}
	if opts.Dependabot.Enabled() {
		AttachDependabot(&rep, FetchDependabotAlerts(opts.Context, repoName, opts.Dependabot, opts.HTTPClient))
	}
	return rep
}

// AttachDependabot merges a GitHub Dependabot alert summary into a repository guardrail report.
func AttachDependabot(rep *Report, summary DependabotSummary) {
	if rep == nil {
		return
	}
	cp := summary
	rep.Dependabot = &cp
	if summary.Error != "" {
		rep.Notes = append(rep.Notes, "Dependabot ingestion error: "+summary.Error)
		return
	}
	if summary.Checked && summary.Critical > 0 {
		rep.Notes = append(rep.Notes, "Open CRITICAL GitHub Dependabot alerts detected")
	}
}

// NewHTTPClient returns a bounded timeout HTTP client for cvedetector and GitHub API calls.
func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}
