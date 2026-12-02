// Package adm maps COPUR repositories to TOGAF ADM phases, BDAT architecture layers, and Zero-Python target stacks.
package adm

import "strings"

// RepoProfile defines the architectural governance posture of one portfolio repository.
type RepoProfile struct {
	Name          string   `json:"name"`
	Domain        string   `json:"domain"`
	ADMPhase      string   `json:"adm_phase"`
	BDATLayer     string   `json:"bdat_layer"`
	TargetStack   string   `json:"target_stack"`
	Category      string   `json:"category"` // "ev-pnc" | "consent" | "fintech" | "news" | "governance" | "legacy-excluded"
	ZeroPythonReq bool     `json:"zero_python_required"`
	Guardrails    []string `json:"guardrails"`
}

var catalog = map[string]RepoProfile{
	"EV_PNC_docs":                                {Domain: "EV Plug&Charge", ADMPhase: "Preliminary / A / B / C / D", BDATLayer: "B+D+A+T", TargetStack: "Go 1.27", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "ADR-0022/0023 Observability"}},
	"EV_PNC_hub-contracts":                       {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Data / Contracts)", BDATLayer: "Data + Application", TargetStack: "Go 1.27 + YAML Pins", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "Contract Pinning"}},
	"EV_PNC_ocpi-model":                          {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Data / Canonical)", BDATLayer: "Data + Application", TargetStack: "Go 1.27 + Java 26", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "Canonical Codegen"}},
	"EV_PNC_simulator":                           {Domain: "EV Plug&Charge", ADMPhase: "Phase D / G (Test Verification)", BDATLayer: "Application + Tech", TargetStack: "Go 1.27 + Distroless", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "Contract Driven Mock"}},
	"EV_PNC_pilot-analytics":                     {Domain: "EV Plug&Charge", ADMPhase: "Phase C / G (Analytics)", BDATLayer: "Data + Application", TargetStack: "Java 26 + Spring Boot 4.1", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "Hexagonal DDD"}},
	"EV_PNC_infra-modules":                       {Domain: "EV Plug&Charge", ADMPhase: "Phase D / G (DevSecOps)", BDATLayer: "Technology", TargetStack: "Go 1.27 + Terraform/Helm", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"forbid-python=true", "Strict Action SHA Pinning"}},
	"EV_PNC_infra":                               {Domain: "EV Plug&Charge", ADMPhase: "Phase D (Cloud Infra)", BDATLayer: "Technology", TargetStack: "Go 1.27 + IaC", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "AWAF Security"}},
	"EV_PNC_planner":                             {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Routing)", BDATLayer: "Application", TargetStack: "Go 1.27", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"golang:1.27.1-alpine", "Zero-Python"}},
	"EV_PNC_telemetry":                           {Domain: "EV Plug&Charge", ADMPhase: "Phase C / D (Telemetry)", BDATLayer: "Data + Tech", TargetStack: "Go 1.27", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"OTel Traceparent", "Zero-Python"}},
	"EV_PNC_hub-gateway":                         {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Gateway)", BDATLayer: "Application", TargetStack: "Java 26 + Gradle", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"AWAF Reliability", "Zero-Python"}},
	"EV_PNC_ocpi-emsp":                           {Domain: "EV Plug&Charge", ADMPhase: "Phase C (eMSP Core)", BDATLayer: "Application", TargetStack: "Java 26 + Gradle", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"Redis Streams Resilience", "Zero-Python"}},
	"EV_PNC_payments":                            {Domain: "EV Plug&Charge", ADMPhase: "Phase C / G (Payments)", BDATLayer: "Business + App + Data", TargetStack: "Java 26 + Gradle", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"Payment Durable Outbox", "AWAF REL04/05/06/09/11"}},
	"EV_PNC_loyalty":                             {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Loyalty)", BDATLayer: "Application + Data", TargetStack: "Java 26 + Gradle", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"Kafka Outbox/DLT", "Zero-Python"}},
	"EV_PNC_invoicing":                           {Domain: "EV Plug&Charge", ADMPhase: "Phase C (Billing)", BDATLayer: "Business + Data", TargetStack: "Java 26 + Gradle", Category: "ev-pnc", ZeroPythonReq: true, Guardrails: []string{"Kafka ISR/DLT", "Zero-Python"}},
	"EV_PnC_Consent_docs":                        {Domain: "Consent Governance", ADMPhase: "Phase A / B (Governance)", BDATLayer: "Business + Data", TargetStack: "Go 1.27", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "Consent Audit Trail"}},
	"EV_PnC_Consent_contracts":                   {Domain: "Consent Governance", ADMPhase: "Phase C (Avro Contracts)", BDATLayer: "Data + Application", TargetStack: "Java 26 + Avro 1.12", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"Checkstyle maxWarnings=0", "Zero-Python"}},
	"EV_PnC_Consent_infra":                       {Domain: "Consent Governance", ADMPhase: "Phase D (Consent Infra)", BDATLayer: "Technology", TargetStack: "Go 1.27 + IaC", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"ADR-0021 Zero-Python", "AWAF Security"}},
	"EV_PnC_Consent_registry":                    {Domain: "Consent Governance", ADMPhase: "Phase C (Registry)", BDATLayer: "Data + Application", TargetStack: "Java 26 + Gradle", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"Consent Ledger", "Zero-Python"}},
	"EV_PnC_Consent_decision":                    {Domain: "Consent Governance", ADMPhase: "Phase C (PDP Engine)", BDATLayer: "Application", TargetStack: "Java 26 + Gradle", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"Low-Latency PDP", "Zero-Python"}},
	"EV_PnC_Consent_testkit":                     {Domain: "Consent Governance", ADMPhase: "Phase G (Conformance)", BDATLayer: "Technology", TargetStack: "Java 26 + Gradle", Category: "consent", ZeroPythonReq: true, Guardrails: []string{"Conformance Suite", "Zero-Python"}},
	"cvedetector":                                {Domain: "DevSecOps Governance", ADMPhase: "Phase G / H (Security Gate)", BDATLayer: "Technology", TargetStack: "Go 1.27 + NVD/OSV/KEV", Category: "governance", ZeroPythonReq: true, Guardrails: []string{"Pre-Push CVE Gate", "KRaft/Zero-Python"}},
	"enterprise-architecture-observer":           {Domain: "EA Observability", ADMPhase: "Preliminary / G / H (Portfolio)", BDATLayer: "B+D+A+T", TargetStack: "Go 1.27 + Distroless", Category: "governance", ZeroPythonReq: true, Guardrails: []string{"CSP default-src self", "ADM + BDAT Unified View"}},
	"AgentiveArchitectureFW_v3":                  {Domain: "FinTech / Banking", ADMPhase: "Phase B / C / D (Agentic Core)", BDATLayer: "B+D+A+T", TargetStack: "Java 21+ / Spring + Temporal", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"redis:8.4.0-alpine", "redpanda:v26.1.14"}},
	"OPF-Agentive-Platform":                      {Domain: "Open Finance (OPF)", ADMPhase: "Phase B / C / D", BDATLayer: "B+D+A+T", TargetStack: "Java + Spring + Temporal + Kafka", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"redis:8.4.0-alpine", "mongo:8.0.37"}},
	"OPF-Agentive-Platform-V3":                   {Domain: "Open Finance (OPF)", ADMPhase: "Phase B / C / D", BDATLayer: "B+D+A+T", TargetStack: "Java + Spring + Temporal + Kafka", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"redis:8.4.0-alpine", "mongo:8.0.37"}},
	"OPF_Agentive_Platform_V4":                   {Domain: "Open Finance (OPF)", ADMPhase: "Phase B / C / D", BDATLayer: "B+D+A+T", TargetStack: "Java + Spring + Temporal + Kafka", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"redis:8.4.0-alpine", "mongo:8.0.37"}},
	"enterprise-loan-management-system":          {Domain: "Enterprise Banking", ADMPhase: "Phase C / D / E (Microservices)", BDATLayer: "B+D+A+T", TargetStack: "Java + Gradle + K8s", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"node:24.22.1", "envoy:v1.37.8", "vault:1.20.1"}},
	"neo-fintechbankx-bpo-process-orchestration": {Domain: "Banking BPO", ADMPhase: "Phase B / C (BPM)", BDATLayer: "Business + App", TargetStack: "Camunda 8 + Spring + K8s", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"AWAF Reliability"}},
	"demo-camunda-k8s":                           {Domain: "Banking BPM", ADMPhase: "Phase D (K8s Camunda)", BDATLayer: "Application + Tech", TargetStack: "Java 26 + K8s", Category: "fintech", ZeroPythonReq: false, Guardrails: []string{"Pinned Images"}},
	"daily-ev-news-serverless-go":                {Domain: "News & Intelligence", ADMPhase: "Phase D (Serverless)", BDATLayer: "Application + Tech", TargetStack: "Go 1.27 + AWS Lambda", Category: "news", ZeroPythonReq: true, Guardrails: []string{"ADR-0024 Accepted: Go 1.27 Port <= 2027-01-01", "AWAF Cost & Reliability"}},
	"daily-ev-news-agent":                        {Domain: "News & Intelligence", ADMPhase: "Phase C / D (Agentic Pipeline)", BDATLayer: "Data + Application", TargetStack: "Node.js 24 TS + Mongo 8.0.37 + Redis 8.4", Category: "news", ZeroPythonReq: false, Guardrails: []string{"node:24.22.1", "Zero :latest", "Redis Sentinel"}},
	"daily-news-agent":                           {Domain: "News & Intelligence", ADMPhase: "Phase C / D", BDATLayer: "Application", TargetStack: "Node.js 24 TS + Prisma", Category: "news", ZeroPythonReq: false, Guardrails: []string{"node:24.22.1"}},
	"dashboard-service":                          {Domain: "News & Intelligence", ADMPhase: "Phase C (Dashboard UI)", BDATLayer: "Application", TargetStack: "Node.js 24 TS + Vite", Category: "news", ZeroPythonReq: false, Guardrails: []string{"node:24.22.1"}},
	"COPUR-portfolio":                            {Domain: "EA Strategy", ADMPhase: "Preliminary / A (Vision & SSOT)", BDATLayer: "Business + Data", TargetStack: "Go 1.27 Port (ADR-0024 <= 2027-01-01)", Category: "governance", ZeroPythonReq: true, Guardrails: []string{"Portfolio SSOT", "ADR-0024 Accepted: Go 1.27 Port <= 2027-01-01"}},
}

// Classify returns the TOGAF ADM & BDAT profile for a repository name.
func Classify(repoName string) RepoProfile {
	if p, ok := catalog[repoName]; ok {
		p.Name = repoName
		return p
	}
	lower := strings.ToLower(repoName)
	p := RepoProfile{Name: repoName, ADMPhase: "Preliminary", BDATLayer: "Application", TargetStack: "Review Pending", Category: "other"}
	switch {
	case strings.Contains(lower, "ev_pnc_consent"):
		p.Domain = "Consent Governance"
		p.Category = "consent"
		p.ZeroPythonReq = true
	case strings.Contains(lower, "ev_pnc"):
		p.Domain = "EV Plug&Charge"
		p.Category = "ev-pnc"
		p.ZeroPythonReq = true
	case strings.Contains(lower, "loan") || strings.Contains(lower, "bank") || strings.Contains(lower, "opf"):
		p.Domain = "FinTech / Banking"
		p.Category = "fintech"
	}
	return p
}

// TrackedRepos returns sorted canonical COPUR portfolio repository names.
func TrackedRepos() []string {
	keys := make([]string, 0, len(catalog))
	for k := range catalog {
		keys = append(keys, k)
	}
	// Deterministic alphabetical order
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}
