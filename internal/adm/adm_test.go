package adm

import "testing"

func TestClassifyPortfolioRepos(t *testing.T) {
	p := Classify("EV_PNC_simulator")
	if !p.ZeroPythonReq || p.Category != "ev-pnc" {
		t.Fatalf("unexpected simulator classification: %+v", p)
	}
	obs := Classify("enterprise-architecture-observer")
	if !obs.ZeroPythonReq || obs.Category != "governance" {
		t.Fatalf("unexpected observer classification: %+v", obs)
	}
	if len(TrackedRepos()) < 30 {
		t.Fatalf("expected >= 30 tracked COPUR repos, got %d", len(TrackedRepos()))
	}
}
