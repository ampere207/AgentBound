# AgentBound

AgentBound is a proposed zero-trust security runtime for AI agents. It mediates tool calls using scoped identity, deterministic authorization, data provenance and MCP tool integrity checks. The runtime assumes that an agent may be compromised.

## Project status

Phase 2 authenticates signed agent delegations and evaluates scoped tool calls with embedded OPA/Rego. The synthetic MCP fixture runs over stdio without a network listener.

```sh
export AGENTBOUND_ISSUER=agentbound-local
export AGENTBOUND_DELEGATION_KEY="$(openssl rand -hex 32)"
docker compose up --build -d
python3 scripts/smoke.py
docker compose down
```

With the same environment, `go run ./cmd/agentbound` runs the gateway locally. Run `go test ./...` to verify authorization and dispatch.

Send `POST /v1/invoke` with a bearer token, `X-AgentBound-Session`, and JSON fields `tool` and `arguments.resource`. The gateway requires an HS256 token with type `agentbound-delegation+jwt`, the configured issuer, audience `agentbound-gateway`, expiry, agent subject, delegated user, session ID, and exact tool/resource scopes. The request session must match the signed session. The embedded policy permits only `fixture_read` on `public/welcome`. The smoke script acts as both issuer and client for local testing. In a deployment, only the trusted issuer and gateway receive the signing key, and the agent receives its scoped token.

## Design

The gateway validates each operation and controls access to downstream credentials. It can allow, deny or pause a request for human approval. Information flow policies limit which destinations may receive derived data, and audit records explain each decision. A planned capability graph will surface risky combinations of authorized tools.

- [Implementation plan](PLAN.md)
- [Architecture and policy contract](docs/architecture.md)
- [Threat model and invariants](docs/threat-model.md)
- [Evaluation and references](docs/evaluation.md)
