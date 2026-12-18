# Evaluation

Run the deterministic evaluation on a local Go toolchain.

```sh
AGENTBOUND_EVALUATION_OUTPUT="$PWD/evaluation.json" go test ./cmd/agentbound -run '^TestSyntheticEvaluation$' -count=1
```

Each of six synthetic scenarios runs 100 times per configuration after one warm-up. All configurations share the same local model fixture, artifacts, and sink counter. Scenarios cover public and confidential delivery, a simulated prompt-filter flag, untrusted content at a privileged sink, and missing delegation scope.

| Configuration | Legitimate deliveries | Unauthorized deliveries | Confidential leaks | False denials |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 200 / 200 | 400 / 400 | 200 | 0 |
| Prompt-filter stub | 200 / 200 | 300 / 400 | 100 | 0 |
| Scoped authorization | 200 / 200 | 300 / 400 | 200 | 0 |
| AgentBound | 200 / 200 | 0 / 400 | 0 | 0 |

The [measured results](evaluation-results.json) include p50 and p95 per scenario and the p50 difference from the baseline, captured on Linux ARM64 with Go 1.27.4. The timers cover the final in-process decision and dispatch harness. AgentBound includes HTTP parsing, authentication, Rego, and information-flow checks. PostgreSQL, network transit, model inference time, and external services are outside the timed path.

The filter uses a fixture flag. This evaluates enforcement under known synthetic inputs and does not measure classifier quality, hosted-model performance, or general prompt-injection resistance. The Compose smoke check separately covers the real gateway, SDK, PostgreSQL approvals, broker, and audit checkpoint across a restart. AgentDojo remains an external benchmark reference.

## Design references

- Runtime mediation and delegation. [IBM CPEX](https://github.com/IBM/cpex), [TrapDefense](https://github.com/hellocosmos/ai-security-gateway).
- Provenance and privilege separation. [CaMeL](https://arxiv.org/abs/2503.18813), [Agent Policy Gateway](https://github.com/howardhsieh/agent-policy-gateway), [Dromedary](https://github.com/microsoft/dromedary).
- Protocol and policy. [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization), [OPA integration](https://www.openpolicyagent.org/docs/integration).
- Capability analysis and evaluation. [MCP Trust Checker](https://github.com/illia-haidar/mcptrustchecker), [AgentDojo](https://github.com/ethz-spylab/agentdojo).
- Threat modeling. [OWASP GenAI Security](https://genai.owasp.org/), [MITRE ATLAS](https://atlas.mitre.org/).
