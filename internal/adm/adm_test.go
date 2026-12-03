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

	if c := Classify("EV_PnC_Consent_new"); c.Category != "consent" || !c.ZeroPythonReq {
		t.Fatalf("unexpected consent fallback: %+v", c)
	}
	if e := Classify("EV_PNC_new"); e.Category != "ev-pnc" || !e.ZeroPythonReq {
		t.Fatalf("unexpected ev-pnc fallback: %+v", e)
	}
	if f := Classify("custom-bank-service"); f.Category != "fintech" || f.ZeroPythonReq {
		t.Fatalf("unexpected fintech fallback: %+v", f)
	}
	if o := Classify("misc-tool"); o.Category != "other" {
		t.Fatalf("unexpected other fallback: %+v", o)
	}
}
