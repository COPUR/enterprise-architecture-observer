# COPUR Enterprise Architecture Strategy & Portfolio Status

- **Generated:** `2026-12-02T06:31:36Z`
- **Tracked Repositories:** 34
- **Zero-Python Conformance (ADR-0021):** 22 / 24 PASS
- **Container CVE Gate (Fail-Closed CRITICAL / KEV):** 34 / 34 PASS (`34` scanned)
- **Gitignore Artifact Guardrails:** 33 / 34 PASS
- **Backlog Progress:** 163 done, 89 open

## TOGAF ADM & BDAT Domain Portfolio

| Repository | Domain | ADM Phase | BDAT | Target Stack | Zero-Python | CVE Gate | Backlog (Open/Done) |
|---|---|---|---|---|---|---|---|
| AgentiveArchitectureFW_v3 | FinTech / Banking | Phase B / C / D (Agentic Core) | B+D+A+T | Java 21+ / Spring + Temporal | N/A | PASS (0 CRIT, 6 HIGH) | 6 / 19 |
| COPUR-portfolio | EA Strategy | Preliminary / A (Vision & SSOT) | Business + Data | Go 1.27 Port / ADR-0024 Pending | FAIL (7) | PASS (0 CRIT, 0 HIGH) | 0 / 0 |
| EV_PNC_docs | EV Plug&Charge | Preliminary / A / B / C / D | B+D+A+T | Go 1.27 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 1 / 5 |
| EV_PNC_hub-contracts | EV Plug&Charge | Phase C (Data / Contracts) | Data + Application | Go 1.27 + YAML Pins | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 7 |
| EV_PNC_hub-gateway | EV Plug&Charge | Phase C (Gateway) | Application | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 8 |
| EV_PNC_infra | EV Plug&Charge | Phase D (Cloud Infra) | Technology | Go 1.27 + IaC | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 4 |
| EV_PNC_infra-modules | EV Plug&Charge | Phase D / G (DevSecOps) | Technology | Go 1.27 + Terraform/Helm | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 9 |
| EV_PNC_invoicing | EV Plug&Charge | Phase C (Billing) | Business + Data | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 2 |
| EV_PNC_loyalty | EV Plug&Charge | Phase C (Loyalty) | Application + Data | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 2 |
| EV_PNC_ocpi-emsp | EV Plug&Charge | Phase C (eMSP Core) | Application | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 5 / 0 |
| EV_PNC_ocpi-model | EV Plug&Charge | Phase C (Data / Canonical) | Data + Application | Go 1.27 + Java 26 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 8 |
| EV_PNC_payments | EV Plug&Charge | Phase C / G (Payments) | Business + App + Data | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 2 |
| EV_PNC_pilot-analytics | EV Plug&Charge | Phase C / G (Analytics) | Data + Application | Java 26 + Spring Boot 4.1 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 9 |
| EV_PNC_planner | EV Plug&Charge | Phase C (Routing) | Application | Go 1.27 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 2 |
| EV_PNC_simulator | EV Plug&Charge | Phase D / G (Test Verification) | Application + Tech | Go 1.27 + Distroless | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 9 |
| EV_PNC_telemetry | EV Plug&Charge | Phase C / D (Telemetry) | Data + Tech | Go 1.27 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 4 / 8 |
| EV_PnC_Consent_contracts | Consent Governance | Phase C (Avro Contracts) | Data + Application | Java 26 + Avro 1.12 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 7 |
| EV_PnC_Consent_decision | Consent Governance | Phase C (PDP Engine) | Application | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 7 |
| EV_PnC_Consent_docs | Consent Governance | Phase A / B (Governance) | Business + Data | Go 1.27 | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 4 |
| EV_PnC_Consent_infra | Consent Governance | Phase D (Consent Infra) | Technology | Go 1.27 + IaC | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 2 |
| EV_PnC_Consent_registry | Consent Governance | Phase C (Registry) | Data + Application | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 4 / 6 |
| EV_PnC_Consent_testkit | Consent Governance | Phase G (Conformance) | Technology | Java 26 + Gradle | PASS (0) | PASS (0 CRIT, 0 HIGH) | 3 / 8 |
| OPF-Agentive-Platform | Open Finance (OPF) | Phase B / C / D | B+D+A+T | Java + Spring + Temporal + Kafka | N/A | PASS (0 CRIT, 12 HIGH) | 5 / 12 |
| OPF-Agentive-Platform-V3 | Open Finance (OPF) | Phase B / C / D | B+D+A+T | Java + Spring + Temporal + Kafka | N/A | PASS (0 CRIT, 12 HIGH) | 8 / 9 |
| OPF_Agentive_Platform_V4 | Open Finance (OPF) | Phase B / C / D | B+D+A+T | Java + Spring + Temporal + Kafka | N/A | PASS (0 CRIT, 58 HIGH) | 13 / 10 |
| cvedetector | DevSecOps Governance | Phase G / H (Security Gate) | Technology | Go 1.27 + NVD/OSV/KEV | PASS (0) | PASS (0 CRIT, 0 HIGH) | 0 / 0 |
| daily-ev-news-agent | News & Intelligence | Phase C / D (Agentic Pipeline) | Data + Application | Node.js 24 TS + Mongo 8.0.37 + Redis 8.4 | N/A | PASS (0 CRIT, 23 HIGH) | 0 / 0 |
| daily-ev-news-serverless-go | News & Intelligence | Phase D (Serverless) | Application + Tech | Go 1.27 + AWS Lambda | FAIL (7) | PASS (0 CRIT, 0 HIGH) | 0 / 0 |
| daily-news-agent | News & Intelligence | Phase C / D | Application | Node.js 24 TS + Prisma | N/A | PASS (0 CRIT, 0 HIGH) | 0 / 0 |
| dashboard-service | News & Intelligence | Phase C (Dashboard UI) | Application | Node.js 24 TS + Vite | N/A | PASS (0 CRIT, 0 HIGH) | 0 / 0 |
| demo-camunda-k8s | Banking BPM | Phase D (K8s Camunda) | Application + Tech | Java 26 + K8s | N/A | PASS (0 CRIT, 27 HIGH) | 0 / 0 |
| enterprise-architecture-observer | EA Observability | Preliminary / G / H (Portfolio) | B+D+A+T | Go 1.27 + Distroless | PASS (0) | PASS (0 CRIT, 0 HIGH) | 2 / 4 |
| enterprise-loan-management-system | Enterprise Banking | Phase C / D / E (Microservices) | B+D+A+T | Java + Gradle + K8s | N/A | PASS (0 CRIT, 94 HIGH) | 0 / 0 |
| neo-fintechbankx-bpo-process-orchestration | Banking BPO | Phase B / C (BPM) | Business + App | Camunda 8 + Spring + K8s | N/A | PASS (0 CRIT, 27 HIGH) | 0 / 0 |
