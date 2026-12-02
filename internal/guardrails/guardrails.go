// Package guardrails evaluates Zero-Python compliance, artifact .gitignore blocks, and live cvedetector status.
package guardrails

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const gitignoreMarker = "# >>> COMPILE & RUNTIME ARTIFACTS GUARDRAILS >>>"

// DefaultCVETimeout accommodates 80+ manifest repos (e.g., ELMS) and macOS iCloud stat latency
// where 15s caused false timeouts; callers can override via --cve-timeout or EA_OBSERVER_CVE_TIMEOUT.
const DefaultCVETimeout = 30 * time.Second

// ScanPath defines the cvedetector HTTP API repository scan endpoint.
const ScanPath = "/api/v1/scan"

// Report summarizes security and engineering guardrail checks for one repository.
type Report struct {
	RepoName           string   `json:"repo_name"`
	PythonFiles        int      `json:"python_files"`
	ZeroPythonOK       bool     `json:"zero_python_ok"`
	GitignoreGuardrail bool     `json:"gitignore_guardrail"`
	CVEScanned         bool     `json:"cve_scanned"`
	CVEPassed          bool     `json:"cve_passed"`
	ImagesTotal        int      `json:"images_total"`
	CriticalCount      int      `json:"critical_count"`
	HighCount          int      `json:"high_count"`
	KEVCount           int      `json:"kev_count"`
	BlockingCount      int      `json:"blocking_count"`
	Notes              []string `json:"notes,omitempty"`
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

// Check evaluates local hygiene and calls the cvedetector HTTP API in fail-closed mode.
// Unscanned or unreachable CVE checks remain CVEPassed=false until verified passing.
func Check(repoName, repoPath string, zeroPythonReq bool, cveAPI string, client *http.Client) Report {
	rep := Report{RepoName: repoName, CVEPassed: false}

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

	if cveAPI != "" && client != nil {
		payload, _ := json.Marshal(map[string]any{
			"repo_path": repoPath,
			"fail_on":   []string{"CRITICAL", "KEV"},
		})
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(cveAPI, "/")+ScanPath, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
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
	}
	if !rep.ZeroPythonOK {
		rep.Notes = append(rep.Notes, "Zero-Python violation: .py files remain")
	}
	if !rep.GitignoreGuardrail {
		rep.Notes = append(rep.Notes, "Missing artifact guardrail block in .gitignore")
	}
	if !rep.CVEScanned {
		rep.Notes = append(rep.Notes, "CVE scan not executed or failed (fail-closed)")
	} else if !rep.CVEPassed {
		rep.Notes = append(rep.Notes, "Blocking CRITICAL/KEV container CVEs detected")
	}
	return rep
}

// NewHTTPClient returns a bounded HTTP client using DefaultCVETimeout.
func NewHTTPClient() *http.Client {
	return NewHTTPClientWithTimeout(DefaultCVETimeout)
}

// NewHTTPClientWithTimeout returns a bounded HTTP client with a positive timeout.
func NewHTTPClientWithTimeout(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultCVETimeout
	}
	return &http.Client{Timeout: timeout}
}
