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

Project policy, tool, resource and trust relationships into Neo4j for defensive reachability analysis. Show the evidence for each finding and validate graph queries against known fixtures. Add a Next.js and TypeScript dashboard with React Flow for graph views, approval status and audit inspection. Expand integrations after the runtime contract stabilizes. Introduce Redis for session or approval-related state when deployment needs justify it, with one authoritative store for single-use approval consumption.

## Release checklist

- Publish a quickstart, policy examples, threat model, evaluation report and known limits.
- Exercise fail-closed behavior, network isolation, replay races and restart recovery in CI.
- Document credential rotation, policy rollback, audit retention and checkpoint verification.
- Decide the open-source license and contribution process before inviting external contributions.
