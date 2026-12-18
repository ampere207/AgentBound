# AgentBound

AgentBound is a proposed zero-trust security runtime for AI agents. It mediates tool calls using scoped identity, deterministic authorization, data provenance and MCP tool integrity checks. The runtime assumes that an agent may be compromised.

## Project status

Phase 1 provides a local Go gateway, a synthetic MCP fixture over stdio, and a Python smoke client. The fixture has no network listener. The local demo uses a fixed allowlist and assumes a trusted caller. Agent authentication and Rego arrive in Phase 2.

```sh
go run ./cmd/agentbound
```

In another terminal, run `python3 scripts/smoke.py`. Run `go test ./...` for the dispatch regression check. To run the gateway in a separate container, use `docker compose up --build` in place of the Go command.

The local endpoint is `POST /v1/invoke` with JSON fields `tool` and `arguments.resource`. Phase 1 allows only `fixture_read` on `public/welcome`. The downstream MCP version is pinned to `2025-11-25`.

## Design

The gateway validates each operation and controls access to downstream credentials. It can allow, deny or pause a request for human approval. Information flow policies limit which destinations may receive derived data, and audit records explain each decision. A planned capability graph will surface risky combinations of authorized tools.

- [Implementation plan](PLAN.md)
- [Architecture and policy contract](docs/architecture.md)
- [Threat model and invariants](docs/threat-model.md)
- [Evaluation and references](docs/evaluation.md)
