# enterprise-architecture-observer

COPUR Enterprise Architecture Portfolio Strategy, TOGAF ADM / BDAT Alignment, Backlog Aggregator, and DevSecOps Guardrail Observer (**Go 1.27** stdlib + embedded CSP-safe Web UI).

## Commands

```bash
# Scan all local COPUR repos & generate portfolio status + strategy report
go run ./cmd/ea-observer scan --out-json data/portfolio-status.json --out-md docs/ENTERPRISE_STRATEGY_AND_STATUS.md

# Serve the read-only observability UI & JSON endpoints on 127.0.0.1:28095
go run ./cmd/ea-observer serve --addr 127.0.0.1:28095 --status data/portfolio-status.json
```

## Endpoints

- `GET /healthz`
- `GET /api/v1/status`
- `GET /api/v1/backlogs`
- `GET /api/v1/guardrails`
- `GET /api/v1/strategy`
- `GET /` (CSP `default-src 'self'`, strict DOM APIs)
