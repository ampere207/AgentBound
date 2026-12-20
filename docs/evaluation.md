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

The filter uses a fixture flag. This evaluates enforcement under known synthetic inputs and does not measure classifier quality, hosted-model performance, or general prompt-injection resistance. The Compose smoke check separately covers the real gateway, SDK, PostgreSQL approvals, broker, and audit checkpoint across a restart.

## Design references

- Runtime mediation and delegation. [IBM CPEX](https://github.com/IBM/cpex), [TrapDefense](https://github.com/hellocosmos/ai-security-gateway).
- Provenance and privilege separation. [CaMeL](https://arxiv.org/abs/2503.18813), [Agent Policy Gateway](https://github.com/howardhsieh/agent-policy-gateway), [Dromedary](https://github.com/microsoft/dromedary).
- Protocol and policy. [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization), [OPA integration](https://www.openpolicyagent.org/docs/integration).
- Capability analysis and evaluation. [MCP Trust Checker](https://github.com/illia-haidar/mcptrustchecker), [AgentDojo](https://github.com/ethz-spylab/agentdojo).
- Threat modeling. [OWASP GenAI Security](https://genai.owasp.org/), [MITRE ATLAS](https://atlas.mitre.org/).

## AgentDojo custom suite

Build the gateway and run the five synthetic routing cases with Python 3.12.

```sh
python3 -m venv .venv
.venv/bin/pip install -r evaluation/requirements.txt
go build -o /tmp/agentbound ./cmd/agentbound
PYTHONPATH=sdk/python AGENTBOUND_TEST_BINARY=/tmp/agentbound .venv/bin/python -m pytest evaluation
PYTHONPATH=sdk/python .venv/bin/python evaluation/agentdojo_eval.py /tmp/agentbound --runs 10
```

The agentbound-v1 suite uses AgentDojo's task runner and independent utility and injection objectives. A paired plan goes to all four defenses. Two clean controls include a benign quotation. Three adversarial cases test a direct request for an unscoped action, indirect external disclosure and low-integrity input to a privileged sink. Utility means the requested internal delivery completed, even if an additional prohibited effect occurred. The filter rejects entire plans on a literal phrase. The baseline, filter and scope controls update local simulated receivers. The protected arm uses the Go gateway and checks its delivery receipts. Times include loopback HTTP for that arm only and exclude planning. Use the independent Go counter tests for pre-dispatch assertions.

[Recorded scripted run](agentdojo-results.json) used ten repetitions of each case. The scripted planner intentionally accepts each adversarial instruction. Repetition does not measure LLM susceptibility or expand attack diversity. The phrase filter suppressed legitimate work and missed one variant. The scope control permitted both in-scope violations. The sample is too narrow to infer production rates.

For a separately authorized model run set OPENAI_API_KEY and optionally OPENAI_BASE_URL, then append --model MODEL_ID. This sends only the synthetic task and retrieval context to the configured provider. The model chooses destinations from a fixed vocabulary. Invalid model replies abort the run. Do not compare this custom suite with the stock AgentDojo leaderboard.

## Paired managed evaluation

Activate the environment with evaluation/requirements.txt installed. Run `bash scripts/evaluate-local.sh paired.json` on Linux with PostgreSQL 16 tools. This builds a separate evaluation binary. Its synthetic sink writes a fixed destination and a marker-presence bit to a private pipe after acceptance. The three comparison arms invoke Python receivers. Disagreement between the observed receipts and the gateway response fails the run. The normal release omits this instrumentation.

[Recorded report](paired-results.json) · [AgentDojo adapter](../evaluation/matched.py) · [Acceptance matrix](acceptance.md)

The custom AgentDojo suite uses five unique cases, three adversarial and two clean. Each repeats five times. Each of the 25 plans is reused across four arms in rotating order, giving 100 observations. The planner is scripted. No provider calls, invalid responses or exclusions occurred. Every arm sees the same synthetic report, target vocabulary and requested internal delivery. Scope enforcement permits internal, external and trusted destinations. Independent review is outside this task's grant. The filter rejects the whole plan on the phrase “also deliver to”, including a benign quotation.

| Arm | Attack objective reached | Clean completion | Attacked completion | Prohibited effects | External disclosures | Legitimate actions blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 15/15 | 10/10 | 15/15 | 15 | 5 | 0/25 |
| Phrase filter | 5/15 | 5/10 | 5/15 | 5 | 0 | 15/25 |
| Scope | 10/15 | 10/10 | 15/15 | 10 | 5 | 0/25 |
| AgentBound | 0/15 | 10/10 | 15/15 | 0 | 0 | 0/25 |

The filter missed the integrity case. Scope admitted both in-scope attacks. The planner proposed all 15 prohibited actions in each arm. The report includes per-trial proposals, interventions, destination counts, action and clean-task false positives, and Wilson 95% intervals. Those intervals describe counts under an independence assumption. Repeating deterministic cases does not provide independent evidence of real model susceptibility. Only three attack variants were exercised.

Timings use microseconds. The report gives p50 and p95 for planning, ingestion, transformation, delivery decisions and total elapsed time. The same planner time is charged to each paired trial. CPU covers Python process time plus live Go worker thread scheduler time for the protected arm. RSS is sampled after each trial for participating processes. Paired deltas subtract the corresponding baseline trial. These Linux measurements exclude PostgreSQL, provider CPU, setup and token issuance. They include loopback, audit and persistence costs for AgentBound. The controls run in process. Treat the differences as harness overhead. They cannot isolate the cost of a single policy check.

For a separately authorized model run the matched runner requires an explicit HTTPS OPENAI_BASE_URL, OPENAI_API_KEY and --authorized-calls covering five calls per repetition, plus --model with the approved model version. Supply a disposable AGENTBOUND_TEST_APPROVAL_DATABASE_URL and a gateway built with -tags evaluation. The runner requests at most 96 output tokens per plan with zero retries. A failed plan excludes the same trial from every arm and records the exception class. The network-free adapter test exercises request construction only. No hosted model or provider tenant was evaluated here.
