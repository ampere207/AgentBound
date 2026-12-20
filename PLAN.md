# Implementation plan

The proposed MVP budget is six to eight weeks at roughly two hours per day. The target environment is ARM64 Ubuntu on WSL2. Start with a single Python integration, one MCP transport and synthetic services. Use a deterministic agent harness for routine tests and hosted inference for separate evaluation.

| Target | Deliverable | Acceptance test |
| --- | --- | --- |
| Week 1 | Pin protocol and dependency versions, define request and decision schemas, and stand up the isolated Go gateway and synthetic tool server | The agent reaches the tool only through the gateway. A denied operation leaves the downstream invocation counter at zero |
| Week 2 | Validate agent and user delegation, scope capabilities and integrate embedded OPA/Rego | Wrong audience, expired delegation, cross-session requests and unauthorized arguments are denied |
| Week 3 | Add Python SDK, MCP schema validation and tool definition pinning | A registered tool runs through the normal SDK path. Tool drift suspends execution until reviewed |
| Week 4 | Track confidentiality, integrity and provenance across model calls and enforce sink policy | A derived confidential result reaches an authorized internal sink and is denied at the external sink |
| Week 5 | Add bound approvals, credential brokering and transactional approval consumption | Modified, expired and concurrently replayed approvals cannot authorize a second or different request |
| Week 6 | Persist redacted audit decisions and outcomes in PostgreSQL, verify a hash chain and export checkpoints | The decision trace reconstructs each request outcome and detects history changes relative to a checkpoint |
| Week 7 | Run reproducible evaluation and verify the Docker Compose deployment | ARM64 CI runs the demo, SDK smoke test and checkpoint verification after restart |
| Week 8 | Package the gateway and SDK, and expose gateway readiness | CI verifies artifact checksums and uses the installed wheel against the Compose deployment |

## After the MVP

Phase 9 projects policy-filtered capabilities into Neo4j and reports fixture information-flow risks with path evidence. Phase 10 adds a local Next.js dashboard with React Flow for exported graph, audit and approval evidence. Phase 11 adds stateless Streamable HTTP MCP and a Python adapter for OpenAI Responses function calls. Phase 12 adds encrypted Redis-backed artifact state for gateway restart recovery, while PostgreSQL remains authoritative for single-use approval consumption.

## Security runtime expansion

Phases 13–17 add the gateway-owned inference loop, registered MCP proxy, context lineage, managed delegation and multi-agent capability analysis. Phase 18 adds controlled AgentDojo comparisons. Phase 19 adds live operations, reviewer decisions, registry and policy administration, policy replay and telemetry. Phase 20 adds enterprise connectors, deployment isolation, credential rotation, recovery verification and release packaging. See [the product specification](specs.md) for design goals and [the README](README.md) for measured behavior and deployment limits.

## Release checklist

- Publish a quickstart, policy examples, threat model, evaluation report and known limits.
- Exercise fail-closed behavior, network isolation, replay races and restart recovery in CI.
- Document credential rotation, policy rollback, audit retention and checkpoint verification.
- Decide the open-source license and contribution process before inviting external contributions.
