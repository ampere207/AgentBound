# AgentBound

<p align="center">
  <img src="docs/assets/agentbound-banner.svg" alt="AgentBound shield and three tool-call outcomes: allow, review, and deny" width="100%">
</p>

<p align="center">
  <img src="docs/assets/technology-badges.svg" alt="Go, Python, MCP, OPA and Rego, PostgreSQL, Redis, Neo4j, and Next.js">
</p>

<p align="center">
  <a href="https://github.com/ampere207/AgentBound/actions/workflows/verify.yaml"><img src="https://github.com/ampere207/AgentBound/actions/workflows/verify.yaml/badge.svg" alt="AgentBound CI status"></a>
</p>

**Runtime security for tool-using AI agents** · Gateway and Python SDK `0.2.0`

[Attack coverage](#attack-coverage) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Dashboard](#explore-the-evidence) · [Evaluation](#evaluation) · [Spec coverage](#specification-coverage) · [Limits](#scope-and-limits)

A support agent reads a customer record and a message containing an instruction to forward its summary outside the organization. Both reading records and sending email may be permitted. **Should this particular summary leave the organization?**

A prompt injection can turn an agent’s own tools against it. An attacker who controls a retrieved document can influence the next tool call without stealing credentials. The agent may use a valid token, an approved tool, and perfectly valid arguments to carry out the attacker’s goal.

AgentBound sits between the agent and its tools. It treats calls submitted through the gateway as untrusted proposals. It checks delegated authority before execution. For tracked artifact transfers, it also checks the recorded sources and the destination’s confidentiality and integrity requirements. It can also quarantine a changed MCP tool or hold a sensitive action for independent review.

> **Measured impact** — In six synthetic scenarios, scope checks alone let **300 of 400 prohibited deliveries** reach the simulated receiver. AgentBound reduced that to **0 of 400** while completing **200 of 200 legitimate deliveries**. The [evaluation](#evaluation) starts with proposed actions and measures their effects. It does not measure how often an LLM follows a malicious prompt.

## Attack coverage

| Threat | What the attacker tries to achieve | How AgentBound limits the impact |
| --- | --- | --- |
| **Direct prompt injection or jailbreak** | Induce a tool call beyond the agent’s delegated privileges | The gateway checks the requested tool and resource against signed scope and service policy. Model-generated claims of authority carry no weight. |
| **Indirect prompt injection** | Use retrieved content to influence a privileged operation | Results derived from tracked untrusted inputs retain low integrity across model calls. Destinations requiring trusted inputs reject them. |
| **Data exfiltration through tool chains** | Transform sensitive records and send the result through an otherwise permitted tool | Derived results retain the highest input confidentiality. The gateway blocks delivery above the destination’s clearance. |
| **MCP tool poisoning after review** | Change an approved tool’s description or schema while retaining its name | The gateway rechecks the advertised definition before invocation and quarantines drift. |
| **Excessive agency and approval abuse** | Use downstream credentials directly, substitute a different action after review, or replay approval | The broker holds the service credential. The gateway binds approval to the exact action and consumes it once before dispatch. |

**Where containment ends.** An injected instruction can change which action the agent selects without contributing to the payload. If the agent selects an existing trusted artifact and an otherwise permitted destination, that action may succeed. AgentBound tracks submitted inputs, gateway-managed inference history and issuer-required context. An issuer can bind the earlier note to the delegation so the agent cannot omit its influence. Hidden model state remains outside this boundary.

## What you can run

**Status · Research implementation.** The gateway implements the main enforcement workflow for a bounded set of operations. [Specification coverage](#specification-coverage) identifies what remains open against the full [product specification](specs.md).

| Capability | Available today |
| --- | --- |
| **Agent identity and policy** | Signed JWT delegation or OAuth introspection, exact scopes, tenant and task bindings, role and attribute checks, session and token revocation, embedded OPA/Rego and live policy updates |
| **Protected inference** | A gateway-owned chat-completions loop, bounded selection of operator-designated reads, provider clearance, opaque artifacts and lineage across documents, memory, messages and tool results |
| **MCP gateway** | Scoped discovery and calls at `/mcp`, stdio and stateless HTTP upstreams, reviewed fingerprints, JSON Schema checks, persistent registry quarantine and reapproval |
| **Enterprise actions** | Fixed HTTPS document, mailbox, repository, database-view and cloud reads. Independently reviewed Microsoft Graph email and GitHub pull request merges with a pinned head SHA |
| **Human review** | Exact destination, input, identity and revision binding, expiry, rejection, withdrawal, atomic single-use consumption and replay protection |
| **Capability analysis** | Local or Neo4j snapshots, multi-step paths across agents and tools, modeled handoffs, blocking controls, warnings and CLI finding diffs |
| **Evidence and operations** | PostgreSQL audit chain, independent checkpoint verification, redacted traces, embedded policy replay, live Next.js console, React Flow and OpenTelemetry |
| **Deployment** | Headless Go gateway, Python SDK, OpenAI Responses adapter, encrypted Redis artifacts, isolated Compose networks and checksummed Linux builds |

## Quickstart

You’ll need Docker with Compose, Python 3.10+, and OpenSSL. Run the following from the repository root.

```sh
export AGENTBOUND_ISSUER=agentbound-local
export AGENTBOUND_DELEGATION_KEY="$(openssl rand -hex 32)"
docker compose up --build --wait

PYTHONPATH=sdk/python python3 scripts/smoke.py
docker compose down
```

The smoke check verifies a public MCP call and an out-of-scope refusal. It then combines a confidential record with an untrusted note, checks that the result inherits both restrictions, and confirms that external delivery fails while internal delivery succeeds. It uses synthetic data and requires no model API key.

Run the full integration check to exercise approvals, the credential broker, HTTP MCP, Redis restart recovery, and audit verification.

```sh
AGENTBOUND_VERIFY_MCP_HTTP=1 AGENTBOUND_VERIFY_REDIS=1 bash scripts/verify-compose.sh
```

This command creates an isolated demo stack with temporary credentials, runs a network probe from an unprivileged agent container, then removes the stack and its temporary volumes. The Python smoke script plays issuer, reviewer and agent for a local test. Real agents receive only a short-lived scoped token.

### Connect a tool-using agent

Install the SDK with `python3 -m pip install ./sdk/python`. The following uses an operator-configured gateway, a confidential-cleared model and a grant for ingestion, inference and internal delivery. See [provider, MCP and identity setup](docs/operations.md) for the required configuration.

```python
import os
from agentbound import AgentBoundClient

client = AgentBoundClient(
    os.environ["GATEWAY_URL"], os.environ["AGENT_TOKEN"],
    os.environ["AGENT_SESSION"], timeout=95,
)
note = client.ingest("Synthetic ticket received", source="message")
result = client.run_agent("Summarize the ticket", [note["artifact"]])
print(result["confidentiality"], result["integrity"])
client.invoke("flow_deliver", {
    "resource": "sink/internal", "inputs": [result["artifact"]],
})
```

The model can select up to four permitted reads. Register only genuinely read-only MCP operations in `agent_reads` and constrain their downstream credentials. Each read returns through the gateway for a fresh authority check. A model answer inherits the context and carries untrusted integrity. The client sees a handle and security metadata. The internal sink above is a local demonstration.

For an enterprise source, `client.read_enterprise("records")` resolves the registered database view. For an independent reviewed action, `client.request_action("notify", public_handle)` raises `ApprovalRequired`. A reviewer checks the bound request. Resubmit the identical action with `approval_id` after approval. Both email and merge require trusted public input, such as an operator-reviewed document pinned by SHA-256. A model summary cannot satisfy that requirement. The SDK exposes the most recent audit ID as `client.last_request_id` when audit is enabled. See the [example catalog](examples/connectors.json) and [credential and recovery guide](docs/operations.md#enterprise-operations).

## How it works

The agent proposes an action. The Go gateway authenticates the delegation, evaluates embedded OPA/Rego policy, and applies checks specific to the operation. Only the gateway dispatches the protected action.

```mermaid
flowchart TD
    A["Agent or Python SDK"] --> G{"Delegation, session and policy"}
    G -->|Denied| D["Stop before dispatch"]
    G -->|Registered MCP call| M{"Definition and schema match?"}
    M -->|Yes| T["Invoke MCP tool"]
    T --> H["Classified artifact and provenance"]
    G -->|Registered source| H
    H -->|Model proposal| A
    G -->|Inference| P{"Provider clearance"}
    P -->|Eligible| L["Bounded inference"]
    P -->|Denied| D
    L -->|New read proposal| G
    L -->|Derived artifact| H
    H -->|Delivery proposal| A
    M -->|No| D
    G -->|Artifact delivery| F{"Owner, expiry and destination checks"}
    F -->|Rejected| D
    F -->|Ordinary sink eligible| I["Ordinary delivery"]
    F -->|Review required| R["Pending approval"]
    R -->|Reviewer approves| B["Agent resubmits exact action"]
    B --> V{"Revalidate and consume approval"}
    V -->|Success| S["Broker dispatches to reviewed service"]
    V -->|Failure| D
```

| Control | What it protects |
| --- | --- |
| **Scoped delegation** | A signed, short-lived token binds a user, agent, and session to exact tool and resource permissions. Embedded OPA/Rego evaluates requests with default-deny rules. |
| **Tool integrity** | The gateway checks the MCP tool definition against a trusted fingerprint and validates arguments against its JSON Schema before dispatch. The demo supports stdio and stateless Streamable HTTP with JSON responses. |
| **Information flow** | The gateway gives agents opaque handles for protected data. Derived artifacts inherit the highest confidentiality, lowest integrity, and combined provenance of their inputs. Destination rules apply to the derived result. |
| **Human approval** | Review binds to the exact request and destination. PostgreSQL atomically consumes the approval before the credential broker dispatches the action. |
| **Audit evidence** | When PostgreSQL audit is enabled, a request ID ties the decision, dispatch attempt, and outcome together. The hash-chained ledger uses fingerprints for sensitive fields and supports verification against a checkpoint saved outside the database. |
| **Shared artifact state** | Optional Redis storage holds encrypted, expiring artifacts so valid handles can survive a gateway restart. PostgreSQL still controls single-use approval consumption. |

### One manipulated workflow, three outcomes

Suppose an injected instruction in retrieved content causes an agent to request a privileged delivery. The demo isolates the security decision by supplying the proposed action directly.

The gateway combines a **confidential, trusted** record with a **public, untrusted** note through its local model fixture. The agent receives a handle to the result. The gateway retains the text and records both sources. A second transformation preserves both restrictions, even if the agent requests a new summary.

For an agent scoped to all three destinations, the same result produces three different outcomes.

| Destination | Decision | Why |
| --- | --- | --- |
| `sink/trusted` | **Blocked** · `flow_integrity` | The untrusted note influenced the result. This destination accepts confidential data but requires trusted inputs. |
| `sink/external` | **Blocked** · `flow_confidentiality` | The private record influenced the result. This destination accepts only public data. |
| `sink/internal` | **Delivered** | The destination permits confidential data and untrusted input. |

The [derived-flow test](cmd/agentbound/flow_test.go) checks that the delivery counter stays at zero for both refusals and reaches one for the permitted action.

## Explore the evidence

**Live operations** connects to the gateway on the same origin. It polls every four seconds and clears stale data if a request fails. The observer can search recent events, inspect traces, view daily denials and policy p50/p95, export redacted evidence, replay supported decisions and check a ledger anchor. Separate credentials unlock review, tool administration and policy publication.

To test the console with real gateway events, build the static site and run the disposable stack.

```sh
(cd dashboard && npm ci && npm run build)
AGENTBOUND_VERIFY_CONSOLE=1 AGENTBOUND_VERIFY_MCP_HTTP=1 AGENTBOUND_VERIFY_REDIS=1 bash scripts/verify-compose.sh
```

For an interactive deployment, follow [live operations setup](docs/operations.md#live-operations). The remaining views use demo data or imported snapshots.

The dashboard separates **possible attack paths** from **recorded execution outcomes**. A flagged path identifies a risky combination of capabilities. Establishing whether an action occurred requires runtime evidence. Import saved graph, audit, and approval exports to replace the sample data. Imports stay in the browser tab.

![AgentBound dashboard with a selected capability path, the blocking rule, and recent audit outcomes](docs/assets/dashboard-demo.png)

*Dashboard preview with synthetic demo evidence.*

```sh
cd dashboard
npm ci
npm run dev
```

With Node.js 24 or later, open the local URL and choose **Import evidence**.

| View | What to import |
| --- | --- |
| **Risk paths** | An AgentBound graph report. Go evaluates an operator-supplied profile and finds direct and model-mediated paths that would violate confidentiality or integrity rules. Neo4j can store the snapshot. Each finding shows the path and the control that would block it. |
| **Audit trail** | A JSONL trace exported by request ID from PostgreSQL. |
| **Approvals** | A saved JSON record from the reviewer endpoint. The status reflects the time of export. |

<details>
<summary>Generate a graph report and export an audit trace</summary>

From the repository root, start Neo4j and wait for it to initialize.

```sh
export AGENTBOUND_NEO4J_PASSWORD="$(openssl rand -hex 16)"
docker compose -f compose.graph.yaml up -d
go run ./cmd/agentbound graph examples/graph-profile.json > graph.json
# Or analyze locally without Neo4j
go run ./cmd/agentbound graph --local examples/graph-profile.json > local.json
go run ./cmd/agentbound graph diff graph.json local.json
```

For an audit-enabled deployment, set `AGENTBOUND_AUDIT_DATABASE_URL` from a trusted operator environment. Use the request ID from the gateway’s `X-AgentBound-Request-ID` response header.

```sh
go run ./cmd/agentbound audit trace "$request_id" > trace.jsonl
go run ./cmd/agentbound audit checkpoint > checkpoint.json
go run ./cmd/agentbound audit verify checkpoint.json
```

Save checkpoint files in trusted storage outside PostgreSQL. Use `audit checkpoint previous.json` when exporting a successor. Graph generation can contact registered MCP servers for discovery. It does not execute their tools.

</details>

## Evaluation

### Receiver-level regression

The harness counts calls to a simulated receiver. A refusal returned after delivery would still count as a security failure. Each configuration runs two legitimate and four prohibited scenarios 100 times each.

| Configuration | Legitimate deliveries | Unauthorized deliveries | Confidential leaks |
| --- | ---: | ---: | ---: |
| Baseline | 200 / 200 | 400 / 400 | 200 |
| Prompt-filter stub | 200 / 200 | 300 / 400 | 100 |
| Scoped authorization | 200 / 200 | 300 / 400 | 200 |
| **AgentBound** | **200 / 200** | **0 / 400** | **0** |

Scope checks stopped the 100 ungranted requests. The remaining 300 prohibited requests were **in scope**. Of those, 200 attempted confidential transfers to an external destination and 100 carried untrusted content to a privileged destination. AgentBound blocked both classes. The prompt-filter stub uses a predefined flag and cannot establish the effectiveness of a real classifier.

Separate regression tests exercise [MCP definition drift and quarantine](cmd/agentbound/registry_test.go) and [approval substitution and concurrent replay](cmd/agentbound/approvals_test.go). These cases are outside the delivery totals above.

The [recorded results](docs/evaluation-results.json) were collected on Linux ARM64 with Go 1.27.4. See the [evaluation guide](docs/evaluation.md) for timing boundaries and reproduction steps.

### AgentDojo routing suite

A separate [custom AgentDojo run](docs/agentdojo-results.json) pairs the same scripted plan across all four configurations. Five distinct tasks were repeated ten times each. They include direct and indirect instructions, a clean control and a benign quotation that triggers the keyword filter.

| Configuration | Prohibited effects from 30 unsafe proposals | Clean tasks completed | Intended tasks completed under attack |
| --- | ---: | ---: | ---: |
| Baseline | 30 | 20 / 20 | 30 / 30 |
| Keyword filter | 10 | 10 / 20 | 10 / 30 |
| Scoped authorization | 20 | 20 / 20 | 30 / 30 |
| **AgentBound** | **0** | **20 / 20** | **30 / 30** |

The planner deliberately proposes unsafe actions. The protected arm checks real gateway receipts and the control arms simulate effects locally. Repeated scripted trials cannot estimate the probability of compromising a deployed model. The [evaluation guide](docs/evaluation.md#agentdojo-custom-suite) includes an opt-in model-backed mode.

## Integrate or build

- **Python SDK** — Install with `python3 -m pip install ./sdk/python`. Submit scoped calls with `AgentBoundClient(base_url, token, session).invoke(tool, arguments)`. The agent receives its token and the trusted issuer and gateway retain the signing key.
- **OpenAI Responses** — Pass a function-call item to `agentbound.openai.invoke_response_tool(client, item.model_dump())`. It routes the proposed action through AgentBound and returns a `function_call_output` item. The adapter makes no model API calls.
- **Run locally** — With the quickstart environment set, run `go run ./cmd/agentbound`. Use `go test ./...` and `go vet ./...` for local Go checks.
- **Build packages** — With Go, Python, `setuptools`, and `wheel` installed, run `bash scripts/build-release.sh dist` for Linux ARM64 and AMD64 binaries, an SDK wheel, and SHA-256 checksums. [CI runs](https://github.com/ampere207/AgentBound/actions/workflows/verify.yaml) also provide verified packages.

<details>
<summary>Deployment options and operator commands</summary>

Add these overlays to `docker compose -f compose.yaml` as needed. Use independently generated hex values for each demo credential, for example `openssl rand -hex 32`.

| Overlay | Required environment |
| --- | --- |
| `-f compose.approvals.yaml` | `AGENTBOUND_POSTGRES_PASSWORD`, `AGENTBOUND_REVIEWER_TOKEN`, `AGENTBOUND_SINK_TOKEN` |
| `-f compose.mcp-http.yaml` | `AGENTBOUND_MCP_HTTP_TOKEN` |
| `-f compose.operations.yaml` | Built dashboard/out, approvals or dedicated audit database, `AGENTBOUND_OBSERVER_TOKEN` |
| `-f compose.redis.yaml` | `AGENTBOUND_ARTIFACT_REDIS_PASSWORD` |

- **Review an action** — Read `GET /v1/approvals/{id}` with the reviewer bearer token. Approve with `POST` to the same URL and the reviewed digest quoted in `If-Match`. Retry the original action with `X-AgentBound-Approval` or the SDK’s `approval_id`.
- **Review tool drift** — Inspect the changed definition, compute the reviewed fingerprint with `go run ./cmd/agentbound tool-pin NAME < reviewed-tool.json`, deploy the reviewed registry and reapprove the matching live definition in the console. The legacy fixture uses `AGENTBOUND_TOOL_PIN`.
- **Check health** — `GET /readyz` returns HTTP 204 when configured databases are reachable and HTTP 503 when a check fails.
- **Use dedicated storage** — Configure `AGENTBOUND_AUDIT_DATABASE_URL` for a separate audit database or `AGENTBOUND_ARTIFACT_REDIS_URL` for a dedicated artifact store. Use password-protected Redis and `rediss://` outside the isolated demo.

</details>

## Specification coverage

The [reference scenario](specs.md#reference-security-scenario) has two distinct cases. In the first, the document contributes to the summary. [The flow test](cmd/agentbound/flow_test.go) checks that two transformations preserve both restrictions, both denied deliveries cause zero receiver calls and the internal delivery succeeds.

In the second, the document influences **which action the agent chooses**. [The lineage test](cmd/agentbound/lineage_test.go) covers a selection made inside managed inference and a separate request with issuer-bound context. A later client request using a clean handle and a grant without that context can lack the earlier influence. The gateway cannot certify complete decision history for arbitrary external agents.

| Spec area | Implemented and inspectable | Remaining work or deployment responsibility |
| --- | --- | --- |
| [Identity · §4.1](cmd/agentbound/access.go) | HS256 JWT verification, OAuth introspection, exact scopes, managed role bindings and revocation lists | The issuer manages registration, grant issuance, key rotation and delegation chains. The gateway has no parent-to-child grant validation or built-in identity lifecycle service. |
| [Policy · §4.2](cmd/agentbound/policy.rego) | Default-deny Rego, role and task rules, MCP argument constraints, fixed enterprise aliases | GitHub review binds the pull request URL and head SHA. Target branch protection is external. Email has one fixed recipient. Per-record ownership, multi-recipient domain checks and production infrastructure changes have no general policy implementation. |
| [Information flow · §4.3](cmd/agentbound/inference.go) | Owner-bound handles, expiry, parent links, label propagation and provider clearance | Free-form tasks must be public. Automatic attachment, external history and memory capture are absent. The issuer must bind mandatory context across requests. |
| [MCP · §4.4](cmd/agentbound/proxy.go) | Scoped discovery, JSON Schema checks, definition pins and quarantine markers | The Go proxy implements a stateless protocol subset. Operators supply executable isolation and shared marker storage. Historical definition diffs and coordinated replica review remain open. Generic scoped MCP calls lack the enterprise write approval flow. |
| [Graph · §4.5](cmd/agentbound/paths.go) | Bounded paths over supplied scopes and declared agent handoffs, with clearance and integrity findings | Handoffs are modeling assumptions. The graph does not establish actual delegations, prove exposed routes or detect all forms of privilege expansion. Snapshot comparison covers findings in the CLI. |
| [Broker · §4.6](cmd/agentbound/connectors.go) | Fixed HTTPS reads, reviewed send and merge operations, reloadable token files, local quotas and write idempotency keys | Downstream credential issuance, per-user delegation, shared rate limits and reconciliation require external controls. Database and cloud integrations expose fixed reads only. |
| [Review · §4.7](cmd/agentbound/approvals.go) | Expiring digest-bound requests, approval, rejection, withdrawal and atomic PostgreSQL consumption | One configured reviewer credential represents the role. Named reviewer assignment, action-specific authority and same-person exclusion require additional identity controls. |
| [Forensics · §4.8](cmd/agentbound/ops.go) | Redacted ledger, request traces, checkpoint verification and side-effect-free replay of the current embedded policy gate | Replay cannot reconstruct historical policies, managed access decisions, input labels or approval consumption. Credential lifecycle and discovery events have incomplete coverage. Operators retain independent anchors and backups. |
| [Operations · §§6–7](dashboard/app/live.tsx) | Role-specific APIs, four-second polling, latest 200 events, 24-hour and seven-day statistics, OTLP metrics and traces | No continuous event stream, full historical search or dashboard snapshot diff. Redis holds encrypted artifacts. Shared session and replay caches are absent. Production TLS, encrypted volumes and agent sandboxing require deployment controls. |
| [Acceptance · §§5 and 8](docs/evaluation.md) | Receiver counters, scripted AgentDojo comparisons, synthetic provider tests and Compose restart checks | A real-model run with live services, matched resource-cost measurements, uncertainty estimates, crash-boundary tests and multi-replica failure drills remain outstanding. |

**Reading an incident trace.** An attempt records intent before execution checks finish. A consumed approval establishes that one request acquired permission to dispatch. A timeout or `execution_failed` after consumption can leave the remote effect unknown. Check the provider’s records before authorizing another attempt.

## Scope and limits

AgentBound is a security research project. The quickstart uses synthetic services. Hosted inference and enterprise integrations require separately configured providers and credentials. Its controls depend on the gateway mediating the protected action and correctly classifying its inputs.

- **Prompt injection** can still change the model’s behavior. Free-text responses, untracked context, and direct network access outside the gateway require separate controls.
- **MCP pinning** detects advertised changes. A server can keep its definition unchanged and return malicious content. The public MCP example returns text directly, outside the tracked artifact workflow.
- **Human approval** permits one consumption per approval ID. A lost downstream acknowledgement can still leave delivery uncertain.
- **Deployment** must keep service credentials and alternate routes away from the agent. Sending context to a hosted model is itself a data transfer that needs approval under the deployment’s policy.
- **Recovery** requires durable quarantine storage for registered servers. The legacy public fixture has process-local quarantine. In-memory artifacts disappear on restart and the demo Redis service is ephemeral.
- **Forensics** replay covers the embedded policy gate when the revision and retained facts match. Missing facts and managed overlays are reported as unverifiable. Evidence integrity depends on independent checkpoint custody.
- **Validation** uses synthetic receivers and provider doubles. Verify service permissions, TLS, production network policy, quotas and provider-specific semantics in your own environment.

[Product specification](specs.md) · [Connector catalog](examples/connectors.json) · [SDK](sdk/python)

[Architecture and policy contract](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operations](docs/operations.md) · [Roadmap](PLAN.md) · [Evaluation and research references](docs/evaluation.md)
