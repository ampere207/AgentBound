# AgentBound

AgentBound is a proposed zero-trust security runtime for AI agents. It mediates tool calls using scoped identity, deterministic authorization, data provenance and MCP tool integrity checks. The runtime assumes that an agent may be compromised.

## Project status

The initial release is in design. The first milestone will demonstrate one Python agent integration and one Go gateway against a local MCP test service using synthetic data.

## Design

The gateway validates each operation and controls access to downstream credentials. It can allow, deny or pause a request for human approval. Information flow policies limit which destinations may receive derived data, and audit records explain each decision. A planned capability graph will surface risky combinations of authorized tools.

- [Implementation plan](PLAN.md)
- [Architecture and policy contract](docs/architecture.md)
- [Threat model and invariants](docs/threat-model.md)
- [Evaluation and references](docs/evaluation.md)
