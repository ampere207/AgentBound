# Evaluation

Run security invariant tests with a deterministic mock agent and synthetic tools. Use Go unit, race, fuzz and integration tests for enforcement and Pytest for the SDK. Cover malformed arguments, missing labels, tool drift, approval concurrency, storage failures and downstream timeouts. Assert the downstream invocation count directly.

Compare four configurations under the same local scenarios and model settings. Use a baseline agent, prompt filtering, conventional tool authorization and full AgentBound enforcement. Keep policy enforcement tests independent of model behavior. Use AgentDojo's synthetic environment where its interfaces fit the evaluation.

Report prevented unauthorized actions, legitimate task completion, false denials, synthetic data leakage, gateway latency percentiles and runtime overhead. Record model versions, fixture revisions, run counts and hardware. Publish limitations and measured results with reproduction steps.

## Design references

- Runtime mediation and delegation. [IBM CPEX](https://github.com/IBM/cpex), [TrapDefense](https://github.com/hellocosmos/ai-security-gateway).
- Provenance and privilege separation. [CaMeL](https://arxiv.org/abs/2503.18813), [Agent Policy Gateway](https://github.com/howardhsieh/agent-policy-gateway), [Dromedary](https://github.com/microsoft/dromedary).
- Protocol and policy. [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization), [OPA integration](https://www.openpolicyagent.org/docs/integration).
- Capability analysis and evaluation. [MCP Trust Checker](https://github.com/illia-haidar/mcptrustchecker), [AgentDojo](https://github.com/ethz-spylab/agentdojo).
- Threat modeling. [OWASP GenAI Security](https://genai.owasp.org/), [MITRE ATLAS](https://atlas.mitre.org/).
