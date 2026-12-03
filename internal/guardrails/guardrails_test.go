package guardrails

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func TestNewHTTPClient(t *testing.T) {
	c := NewHTTPClient()
	if c == nil || c.Timeout <= 0 {
		t.Fatalf("expected bounded HTTP client, got %+v", c)
	}
}

func TestCheckLocalHygieneAndSkippedDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("# >>> COMPILE & RUNTIME ARTIFACTS GUARDRAILS >>>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// .py files inside skipped directories must not fail Zero-Python.
	if err := os.MkdirAll(filepath.Join(dir, ".venv"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".venv", "ignored.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := Check("clean-repo", dir, true, "", nil)
	if !rep.ZeroPythonOK || rep.PythonFiles != 0 || !rep.GitignoreGuardrail || !rep.CVEPassed || rep.CVEScanned {
		t.Fatalf("unexpected clean report: %+v", rep)
	}
	if len(rep.Notes) != 0 {
		t.Fatalf("expected no notes for clean repo, got %v", rep.Notes)
	}

	// Add a Python file outside skipped directories and remove .gitignore.
	if err := os.Remove(filepath.Join(dir, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "script.py"), []byte("print(2)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := Check("dirty-repo", dir, true, "", nil)
	if bad.ZeroPythonOK || bad.PythonFiles != 1 || bad.GitignoreGuardrail {
		t.Fatalf("unexpected dirty report: %+v", bad)
	}
	if len(bad.Notes) != 2 {
		t.Fatalf("expected 2 notes, got %v", bad.Notes)
	}
}

func TestCheckWithCVEDetectorAndDependabot(t *testing.T) {
	client := mockClient(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Host {
		case "cvedetector.local":
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/scan" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"passed": false,
				"summary": map[string]any{
					"images_total":   2,
					"critical":       1,
					"high":           3,
					"kev":            1,
					"blocking_count": 2,
				},
			})
		case "github.local":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"vulnerabilityAlerts": map[string]any{
							"nodes": []map[string]any{
								{
									"number": 11,
									"state":  "OPEN",
									"securityVulnerability": map[string]any{
										"severity": "CRITICAL",
										"package":  map[string]any{"ecosystem": "GO", "name": "example.com/pkg"},
										"advisory": map[string]any{"ghsaId": "GHSA-1111-2222-3333", "summary": "critical issue"},
									},
								},
							},
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						},
					},
				},
			})
		default:
			http.Error(w, "unexpected host", http.StatusNotFound)
		}
	})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(gitignoreMarker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := CheckWithOptions("demo-repo", dir, true, Options{
		CVEAPI:     "http://cvedetector.local",
		HTTPClient: client,
		Context:    context.Background(),
		Dependabot: DependabotConfig{
			Mode:       "graphql",
			Owner:      "COPUR",
			Token:      "unit-test-bearer",
			GraphQLURL: "https://github.local/graphql",
		},
	})

	if !rep.CVEScanned || rep.CVEPassed || rep.CriticalCount != 1 || rep.HighCount != 3 || rep.KEVCount != 1 || rep.BlockingCount != 2 || rep.ImagesTotal != 2 {
		t.Fatalf("unexpected cve report: %+v", rep)
	}
	if rep.Dependabot == nil || !rep.Dependabot.Checked || rep.Dependabot.Source != "graphql" || rep.Dependabot.Critical != 1 || rep.Dependabot.OpenTotal != 1 {
		t.Fatalf("unexpected dependabot report: %+v", rep.Dependabot)
	}
	joined := strings.Join(rep.Notes, " | ")
	if !strings.Contains(joined, "Blocking CRITICAL/KEV") || !strings.Contains(joined, "Open CRITICAL GitHub Dependabot") {
		t.Fatalf("expected both CVE and Dependabot notes, got %q", joined)
	}
}

func TestAttachDependabotNilAndError(t *testing.T) {
	AttachDependabot(nil, DependabotSummary{Error: "ignored"})

	rep := Report{RepoName: "demo"}
	AttachDependabot(&rep, DependabotSummary{Source: "rest", Error: "rest status 403: forbidden"})
	if rep.Dependabot == nil || rep.Dependabot.Error == "" {
		t.Fatalf("expected error summary attached: %+v", rep)
	}
	if len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "Dependabot ingestion error:") {
		t.Fatalf("expected error note, got %v", rep.Notes)
	}
}
