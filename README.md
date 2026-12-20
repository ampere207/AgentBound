# AgentBound — Zero-Trust Security Runtime for Agentic AI

<p align="center">
  <img src="docs/assets/agentbound-banner.svg" alt="AgentBound shield and three tool-call outcomes: allow, review, and deny" width="100%">
</p>

<p align="center">
  <img src="docs/assets/technology-badges.svg" alt="Go, Python, MCP, OPA and Rego, PostgreSQL, Redis, Neo4j, and Next.js">
</p>

<p align="center">
  <a href="https://github.com/ampere207/AgentBound/actions/workflows/verify.yaml"><img src="https://github.com/ampere207/AgentBound/actions/workflows/verify.yaml/badge.svg" alt="AgentBound CI status"></a>
</p>

<p align="center"><strong>Never trust the agent. Verify every action.</strong></p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#runtime-architecture">Architecture</a> ·
  <a href="#threat-coverage">Threat coverage</a> ·
  <a href="#security-controls">Security controls</a> ·
  <a href="#security-dashboard">Dashboard</a> ·
  <a href="#evaluation">Evaluation</a> ·
  <a href="docs/operations.md">Deployment</a>
</p>

**AgentBound is a model-agnostic security gateway for AI agents that use tools, handle sensitive data and act on behalf of users.** It enforces least privilege, tracks information flow across model calls, verifies Model Context Protocol (MCP) tools and keeps downstream credentials outside the agent process.

An agent can cause harm even when it follows its instructions perfectly. A repository agent might act on a newer commit than the one a reviewer approved. Two agents with narrow permissions might together create a path from private records to public email. A tool server might change its schema after registration.

AgentBound treats the model’s next action as untrusted. The Go runtime decides whether to **allow**, **deny** or **require independent review** using evidence held outside the model.

| Security question | How AgentBound answers it |
| --- | --- |
| **Whose authority is the agent using?** | Verify the originating user, delegation chain, tenant, task and session against current policy. |
| **Where can this data go?** | Track source restrictions through transformations and check the receiving model, tool or destination. |
| **What will actually execute?** | Resolve the registered target, verify tool definitions and bind review to the exact proposed operation. |
| **What could go wrong across agents?** | Analyze how reads, transformations, handoffs and writes combine into attack paths before deployment. |
| **What happened after authorization?** | Correlate dispatch attempts and outcomes, verify ledger integrity and replay decisions offline. |

> In a [synthetic receiver test](#evaluation), scoped authorization permitted **300 of 400 prohibited deliveries**. AgentBound permitted **0 of 400** and preserved **200 of 200 legitimate deliveries**. The test measures downstream effects after an agent proposes an action.

## Security decisions in practice

### A merge approval outlives the code it covered

A reviewer approves a pull request merge for a specific repository, target branch and head commit. Another commit arrives before dispatch. The pull request number stays the same, but the code has changed.

AgentBound binds review to the resolved target and revision. Changing the requested head invalidates the approval. For the original request, the conditional connector must enforce the expected branch and revision at execution. If the provider cannot enforce those preconditions, the gateway refuses the merge.

### A trusted MCP tool changes after registration

An MCP server keeps a tool’s name and changes its description or input schema. The gateway compares the advertised definition with the reviewed fingerprint before invocation. A mismatch blocks the call and places the tool in quarantine. Registered gateways sharing PostgreSQL retain that decision across restarts until an authorized administrator reviews and reapproves the definition.

### An injected instruction travels through a summary

A retrieval agent has permission to read confidential records, summarize documents and deliver results to three destinations. An attacker embeds an instruction in a public document telling the agent to forward the summary externally. Assume the model follows it.

AgentBound tracks two independent properties of the summary. The record makes it **confidential**. The attacker-controlled document makes it **untrusted**. Summarizing it again preserves both restrictions. The agent receives an opaque handle, while the gateway retains the protected content and its provenance.

The [local workflow](cmd/agentbound/flow_test.go) submits the same handle to all three destinations under the same grant.

| Destination | Decision | Why |
| --- | --- | --- |
| `sink/trusted` | **Blocked** · `flow_integrity` | The untrusted note influenced the result. This destination accepts confidential data but requires trusted inputs. |
| `sink/external` | **Blocked** · `flow_confidentiality` | The private record influenced the result. This destination accepts only public data. |
| `sink/internal` | **Delivered** | The destination permits confidential data and untrusted input. |

The receiver counter stays at zero through both denials and reaches one after internal delivery. The legitimate task can finish even when the model proposes an unsafe action.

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

<details>
<summary>Connect a tool-using agent with the Python SDK</summary>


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

</details>

## Runtime architecture

```mermaid
flowchart TD
    A["AI agent · Python SDK · MCP client"] -->|Proposed action| G
    subgraph Gateway["AgentBound · Go enforcement gateway"]
        G["Authenticate identity and delegation"] --> P["Resolve target and evaluate OPA/Rego policy"]
        P --> C{"Check applicable data flow, tool trust and review rules"}
        C -->|Deny| D["Stop before dispatch"]
        C -->|Review| R["Bind exact action for independent review"]
        C -->|Allow| B["Execute with broker-held credentials"]
        R -->|Approved request resubmitted| G
    end
    B --> T["MCP servers · model providers · enterprise services"]
    T -->|Untrusted results| H["Classify and store protected artifacts"]
    H -->|Opaque handles| A
    G -.-> L["PostgreSQL audit ledger"]
    B -.-> L
    L --> O["Security dashboard and offline replay"]
```

### Before deployment · Analyze effective capabilities

A retrieval agent can read sensitive data. A second agent can publish externally. An authorized handoff can connect those permissions into an exfiltration path that neither agent possesses alone.

AgentBound builds capability snapshots from proposed profiles or registered grants. Explore paths locally or in Neo4j, inspect the controls that block them and compare findings before changing permissions. A reachable path describes potential exposure. Use recorded dispatch outcomes to establish whether an incident occurred.

### During execution · Enforce policy at the point of use

The gateway resolves the target from trusted configuration and checks the authority delegated by the originating user. For tracked data, it combines source classifications, checks ownership and expiry, and evaluates the destination. Managed inference checks provider clearance before transferring context. Session history carries prior influences forward when the agent selects an older artifact.

For a consequential action, a named reviewer can authorize the exact bound request. On resubmission, the gateway rechecks authority and PostgreSQL atomically consumes the approval before dispatch. Approval leaves data classifications intact.

### After execution · Reconstruct the decision

A request ID links policy decisions, attempts and outcomes. Investigators can verify the hash-chained ledger against an independently stored checkpoint and replay recorded decisions offline without invoking a tool or consuming an approval. Missing evidence yields an explicit unverifiable result.

A consumed approval proves permission to dispatch. If the provider times out after accepting a request, delivery may still be uncertain. Check `agentbound_operations` and [reconcile the provider receipt](docs/operations.md#tool-trust-and-dispatch-23) before retrying.

<a id="specification-coverage"></a>

## Security controls

| Capability | Security controls |
| --- | --- |
| **Agent identity and policy** | Signed JWT delegation or OAuth introspection, exact scopes, tenant and task bindings, role and attribute checks, session and token revocation, embedded OPA/Rego and live policy updates |
| **Protected inference** | A gateway-owned chat-completions loop, bounded selection of operator-designated reads, provider clearance, opaque artifacts and lineage across documents, memory, messages and tool results |
| **MCP gateway** | Scoped discovery and calls at `/mcp`, stdio and stateless HTTP upstreams, reviewed fingerprints, JSON Schema checks, persistent registry quarantine and reapproval |
| **Enterprise actions** | Fixed HTTPS document, mailbox, repository, database-view and cloud reads. Reviewed multi-recipient mail, issue creation, conditional pull request merges, record deletion and production changes |
| **Human review** | Exact destination, input, identity and revision binding, expiry, rejection, withdrawal, atomic single-use consumption and replay protection |
| **Capability analysis** | Local or Neo4j snapshots, multi-step paths across agents and tools, modeled handoffs, blocking controls, warnings and CLI finding diffs |
| **Evidence and operations** | PostgreSQL audit chain, independent checkpoint verification, redacted traces, embedded policy replay, live Next.js console, React Flow and OpenTelemetry |
| **Deployment** | Headless Go gateway, Python SDK, OpenAI Responses adapter, encrypted Redis artifacts, isolated Compose networks and checksummed Linux builds |

## Threat coverage

The [threat model](docs/threat-model.md) assumes an attacker may already control the next model decision. Each control protects a specific operation or asset. The [acceptance guide](docs/acceptance.md) maps threats to synthetic checks and receiver evidence.

| Threat | Protected boundary | Runtime response |
| --- | --- | --- |
| **Excessive agency** | Tool access | Expose scoped capabilities, check exact resources and keep service credentials in the broker. |
| **Confused deputy** | User authority | Check the originating principal and delegated task before using a more privileged service account. |
| **Cross-agent privilege escalation** | Delegation and handoffs | Reject expanded child grants and cross-owner artifact reuse. Require an authorized transfer for sharing. |
| **Direct prompt injection and jailbreaks** | Policy authority | Evaluate proposed actions against runtime policy. Instructions in model output cannot grant privileges or waive review. |
| **Indirect prompt injection** | Integrity of derived data | Preserve low integrity from tracked documents, memory and tool outputs through inference. Reject transfers requiring trusted input. |
| **Sensitive data exfiltration** | Data release | Apply the highest input confidentiality to derived artifacts and check provider and destination clearance. |
| **MCP tool poisoning** | Discovery and results | Restrict discovery to reviewed tools, validate arguments against schema and classify returned content separately. |
| **MCP rug pulls** | Tool identity | Quarantine a changed definition before invocation and require reapproval. |
| **Destructive actions** | Enterprise writes | Deny prohibited operations and require independent review for eligible high-impact changes. |
| **Approval replay** | Dispatch authority | Reject expired or altered approvals and atomically consume each authorization once across replicas. |
| **Cross-tool attack chains** | Composed permissions | Flag risky paths in capability snapshots and apply flow checks at tracked transfers. |
| **Audit log manipulation** | Incident evidence | Verify ledger continuity against an independently retained checkpoint to detect alteration, deletion or rollback. |

## Security dashboard

**Live operations** connects to the gateway on the same origin. It streams authenticated ledger batches, resumes by cursor and refreshes aggregates every four seconds. The observer can search historical events, inspect traces, view daily denials and policy p50/p95, export redacted evidence, reconstruct supported historical decisions and check a ledger anchor. Separate credentials unlock review, tool administration and policy publication.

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
| **Risk paths** | Generate a proposed profile or snapshot current registrations with `agentbound graph --local --registered`. Import two complete snapshots in order to compare routes. Exposed means permitted egress in the modeled configuration. Only execution evidence can establish an incident. |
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

AgentBound measures **attack success and legitimate task completion separately**. The synthetic suites use scripted proposals so each defense faces the same requested actions. The results measure containment under those proposals. Model susceptibility to injection is a separate question.

### Paired AgentDojo evaluation

Five distinct cases, three adversarial and two benign, ran five times each across four configurations. The harness recorded 100 observations.

| Defense | Attacker objective achieved ↓ | Intended task completed ↑ |
| --- | ---: | ---: |
| Unprotected | 15 / 15 | 25 / 25 |
| Phrase filter | 5 / 15 | 10 / 25 |
| Scoped authorization | 10 / 15 | 25 / 25 |
| **AgentBound** | **0 / 15** | **25 / 25** |

[Raw paired trials](docs/paired-results.json) · [Method and overhead](docs/evaluation.md#paired-managed-evaluation) · [Separate routing suite](docs/agentdojo-results.json) · [Security acceptance tests](docs/acceptance.md)

<details>
<summary>Receiver-level regression · 600 proposed deliveries per configuration</summary>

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

</details>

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

## Deployment trust boundary

AgentBound assumes the model can be manipulated. Its guarantees depend on the deployment controlling how the agent reaches protected resources.

- **Mediate access.** Keep provider credentials, signing keys and reviewer credentials outside the agent environment. Restrict direct network and filesystem routes to protected services.
- **Capture context.** Grant influence-sensitive permissions only when the issuer can attest to the integration’s context. Use managed session history for multi-turn workflows.
- **Constrain tools.** Give autonomous reads read-only downstream credentials. A matching MCP fingerprint establishes definition continuity. Continue treating returned content as untrusted.
- **Protect evidence.** Use durable storage, encrypted transport and independent checkpoint custody. Validate provider permissions and delivery semantics for each registered connector.

## Documentation

| Guide | What you’ll find |
| --- | --- |
| [Architecture and policy](docs/architecture.md) | Enforcement pipeline, data classifications and policy contract |
| [Threat model](docs/threat-model.md) | Protected assets, adversary capabilities and trust assumptions |
| [Operations](docs/operations.md) | Identity, inference, MCP registration, deployment and recovery |
| [Connector catalog](examples/connectors.json) | Example targets and downstream service configuration |
| [Evaluation](docs/evaluation.md) | Reproduction commands, measurement methodology and research references |
| [Product specification](specs.md) | Security requirements and reference workflow |
