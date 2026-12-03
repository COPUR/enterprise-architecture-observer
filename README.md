# enterprise-architecture-observer

COPUR Enterprise Architecture Portfolio Strategy, TOGAF ADM / BDAT Alignment, Backlog Aggregator, and DevSecOps Guardrail Observer (**Go 1.27** stdlib + embedded CSP-safe Web UI).

## Commands

```bash
# Scan all local COPUR repos & generate portfolio status + strategy report
go run ./cmd/ea-observer scan --out-json data/portfolio-status.json --out-md docs/ENTERPRISE_STRATEGY_AND_STATUS.md

# Scan with optional GitHub Dependabot open-alert ingestion alongside local cvedetector scans
# Modes: off (default) | auto (GraphQL with REST fallback) | graphql | rest
GITHUB_TOKEN="<token-with-vulnerability-alerts-read>" \
go run ./cmd/ea-observer scan \
  --github-mode auto \
  --github-owner COPUR \
  --out-json data/portfolio-status.json \
  --out-md docs/ENTERPRISE_STRATEGY_AND_STATUS.md

# Serve the read-only observability UI & JSON endpoints on 127.0.0.1:28095
go run ./cmd/ea-observer serve --addr 127.0.0.1:28095 --status data/portfolio-status.json
```

## Optional GitHub Dependabot Ingestion

Dependabot ingestion is disabled by default (`--github-mode off`) so offline scans remain unchanged. When enabled (`auto`, `graphql`, or `rest`), `ea-observer scan` reads the GitHub token from `--github-token-env` (default `GITHUB_TOKEN`, falling back to `GH_TOKEN`) and records per-repository open Dependabot alert counts (`critical`, `high`, `moderate`, `low`) alongside local `cvedetector` scan results.

```mermaid
flowchart LR
  Scan["ea-observer scan"] --> Local["Local hygiene (.gitignore, Zero-Python)"]
  Scan --> CVE["Optional cvedetector HTTP API"]
  Scan --> Mode{"--github-mode"}
  Mode -->|off| Merge["PortfolioSummary JSON + Markdown + Web UI"]
  Mode -->|graphql / auto| GQL["GitHub GraphQL vulnerabilityAlerts (OPEN)"]
  GQL -->|ok| Merge
  GQL -->|auto fallback| REST["GitHub REST /dependabot/alerts?state=open"]
  Mode -->|rest| REST
  REST --> Merge
```

## Endpoints

- `GET /healthz`
- `GET /api/v1/status`
- `GET /api/v1/backlogs`
- `GET /api/v1/guardrails`
- `GET /api/v1/strategy`
- `GET /` (CSP `default-src 'self'`, strict DOM APIs)
