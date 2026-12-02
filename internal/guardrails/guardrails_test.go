package guardrails

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckContractAndFailClosedSemantics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(gitignoreMarker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var gotPath string
	var gotBody map[string]any
	passSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"passed": true,
			"summary": map[string]any{
				"images_total": 2, "critical": 0, "high": 1, "kev": 0, "blocking_count": 0,
			},
		})
	}))
	defer passSrv.Close()

	rep := Check("sample", dir, true, passSrv.URL, NewHTTPClient())
	if gotPath != ScanPath {
		t.Fatalf("expected endpoint %q, got %q", ScanPath, gotPath)
	}
	if gotBody["repo_path"] != dir {
		t.Fatalf("expected repo_path %q, got %v", dir, gotBody["repo_path"])
	}
	if !rep.CVEScanned || !rep.CVEPassed || !rep.ZeroPythonOK || !rep.GitignoreGuardrail {
		t.Fatalf("expected passing report, got %+v", rep)
	}

	// Empty cveAPI must fail closed
	unscanned := Check("sample", dir, true, "", NewHTTPClient())
	if unscanned.CVEScanned || unscanned.CVEPassed {
		t.Fatalf("expected unscanned repo to fail closed, got %+v", unscanned)
	}

	// Non-200 HTTP error must fail closed
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer errSrv.Close()
	failedHTTP := Check("sample", dir, true, errSrv.URL, NewHTTPClient())
	if failedHTTP.CVEScanned || failedHTTP.CVEPassed {
		t.Fatalf("expected HTTP 503 scan to fail closed, got %+v", failedHTTP)
	}
}
