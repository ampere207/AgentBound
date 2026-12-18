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

**A zero-trust security gateway for AI agents that use tools.**

[Quickstart](#quickstart) · [Architecture](#how-it-works) · [Dashboard](#explore-the-evidence) · [Evaluation](#evaluation) · [Scope](#scope-and-limits)

Imagine an AI support agent reads a confidential customer record, summarizes it, and tries to send the summary outside the company. It may have permission to send messages, but the summary still contains confidential information. **AgentBound allows delivery to an authorized internal destination and blocks delivery to the external one.** The decision happens before the destination receives anything.

AgentBound sits between an agent and its tools. The agent proposes an action. The Go gateway checks the agent’s delegated permissions, the tool’s integrity, and where the data is allowed to go. The gateway can **allow**, **deny**, or **require human approval**. Downstream credentials stay with the gateway.

## Quickstart

You’ll need Docker with Compose, Python 3, and OpenSSL. From the repository root, run:

```sh
export AGENTBOUND_ISSUER=agentbound-local
export AGENTBOUND_DELEGATION_KEY="$(openssl rand -hex 32)"
docker compose up --build --wait

PYTHONPATH=sdk/python python3 scripts/smoke.py
docker compose down
```

The smoke check exercises an allowed tool call, an out-of-scope call, and a synthetic confidential summary delivered internally and blocked externally. It generates a short-lived delegation locally and uses no model API or real customer data.

To try approvals, the credential broker, Redis restart recovery, and the audit ledger together, run:

```sh
AGENTBOUND_VERIFY_MCP_HTTP=1 AGENTBOUND_VERIFY_REDIS=1 bash scripts/verify-compose.sh
```

This command creates an isolated demo stack with temporary credentials, then removes the stack and its temporary volumes.

## How it works

```mermaid
flowchart LR
    A["AI agent or Python SDK"] -->|"Propose a tool call"| G["Go gateway"]
    G --> P["Signed delegation, Rego policy, tool pin, data labels"]
    P -->|"Allow"| T["MCP tool or protected destination"]
    P -->|"Require approval"| R["Reviewer"]
    R -->|"Retry exact approved request"| G
    P -->|"Deny"| D["Return a reason"]
    G -.->|"Record decisions and outcomes"| L["PostgreSQL audit ledger"]
```

| Control | What it protects |
| --- | --- |
| **Scoped delegation** | A signed, short-lived token binds a user, agent, and session to exact tool and resource permissions. Embedded OPA/Rego evaluates requests with default-deny rules. |
| **Tool integrity** | The gateway checks the MCP tool definition against a trusted fingerprint and validates arguments against its JSON Schema before dispatch. The demo supports stdio and stateless Streamable HTTP with JSON responses. |
| **Information flow** | The gateway gives agents opaque handles for protected data. Derived artifacts inherit the highest confidentiality, lowest integrity, and combined provenance of their inputs. Destination rules apply to the derived result. |
| **Human approval** | Review binds to the exact request and destination. PostgreSQL atomically consumes the approval before the credential broker dispatches the action. |
| **Audit evidence** | A request ID ties the decision, dispatch attempt, and outcome together. The hash-chained ledger uses fingerprints for sensitive fields and supports verification against a checkpoint saved outside the database. |
| **Shared artifact state** | Optional Redis storage holds encrypted, expiring artifacts so valid handles can survive a gateway restart. PostgreSQL still controls single-use approval consumption. |

### Follow a confidential summary

```mermaid
flowchart LR
    C["Customer record"] -->|"Confidential handle"| M["Model summarizes it"]
    M -->|"Summary inherits confidentiality"| G{"Destination policy"}
    G -->|"Allowed"| I["Authorized internal inbox"]
    G -->|"Blocked"| X["External destination"]
    classDef allowed fill:#153c34,stroke:#6ee7bd,color:#e2fff5
    classDef blocked fill:#432732,stroke:#eb91a8,color:#ffe9ef
    class I allowed
    class X blocked
```

## Explore the evidence

The dashboard opens with sample data and can import real exports. It lets you follow flagged paths, filter authorization outcomes, and inspect saved approval records. Imports stay in the browser tab.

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
| **Risk paths** | An AgentBound graph report. Neo4j models an operator-supplied permission profile and identifies direct and model-mediated paths that would violate confidentiality or integrity rules. Each finding shows the path and the control that would block it. |
| **Audit trail** | A JSONL trace exported by request ID from PostgreSQL. |
| **Approvals** | A saved JSON record from the reviewer endpoint. The status reflects the time of export. |

<details>
<summary>Generate a graph report and export an audit trace</summary>

From the repository root, start Neo4j and wait for it to initialize:

```sh
export AGENTBOUND_NEO4J_PASSWORD="$(openssl rand -hex 16)"
docker compose -f compose.graph.yaml up -d
go run ./cmd/agentbound graph examples/graph-profile.json > graph.json
```

For an audit-enabled deployment, set `AGENTBOUND_AUDIT_DATABASE_URL` from a trusted operator environment. Use the request ID from the gateway’s `X-AgentBound-Request-ID` response header:

```sh
go run ./cmd/agentbound audit trace "$request_id" > trace.jsonl
go run ./cmd/agentbound audit checkpoint > checkpoint.json
go run ./cmd/agentbound audit verify checkpoint.json
```

Save checkpoint files in trusted storage outside PostgreSQL. Use `audit checkpoint previous.json` when exporting a successor. The graph command models capability combinations without invoking any tools.

</details>

## Evaluation

| Configuration | Legitimate deliveries | Unauthorized deliveries | Confidential leaks |
| --- | ---: | ---: | ---: |
| Baseline | 200 / 200 | 400 / 400 | 200 |
| Prompt-filter stub | 200 / 200 | 300 / 400 | 100 |
| Scoped authorization | 200 / 200 | 300 / 400 | 200 |
| **AgentBound** | **200 / 200** | **0 / 400** | **0** |

These are results from six synthetic scenarios, each repeated 100 times per configuration on Linux ARM64 with Go 1.27.4. The [evaluation guide](docs/evaluation.md) explains the setup and how to reproduce it. [Raw results](docs/evaluation-results.json) include latency measurements for the in-process decision and dispatch path.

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
| `-f compose.redis.yaml` | `AGENTBOUND_ARTIFACT_REDIS_PASSWORD` |

- **Review an action** — Read `GET /v1/approvals/{id}` with the reviewer bearer token. Approve with `POST` to the same URL and the reviewed digest quoted in `If-Match`. Retry the original action with `X-AgentBound-Approval` or the SDK’s `approval_id`.
- **Review tool drift** — Inspect the changed definition, compute the expected fingerprint with `go run ./cmd/agentbound tool-pin < reviewed-tool.json`, set `AGENTBOUND_TOOL_PIN`, and restart the gateway.
- **Check health** — `GET /readyz` returns HTTP 204 when configured databases are reachable and HTTP 503 when a check fails.
- **Use dedicated storage** — Configure `AGENTBOUND_AUDIT_DATABASE_URL` for a separate audit database or `AGENTBOUND_ARTIFACT_REDIS_URL` for a dedicated artifact store. Use password-protected Redis and `rediss://` outside the isolated demo.

</details>

## Scope and limits

AgentBound is a working portfolio MVP built around a synthetic model, fixture policies, and mediated tools. The evaluation measures this controlled setup. It does not establish production readiness or general resistance to prompt injection.

The dashboard shows saved exports. MCP quarantine lasts for the lifetime of a gateway process. The default in-memory store clears on gateway restart, and the optional demo Redis instance is ephemeral. Hosted model traffic, arbitrary integrations, and actions outside the gateway require separate controls.

[Architecture and policy contract](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Operations](docs/operations.md) · [Roadmap](PLAN.md) · [Evaluation and research references](docs/evaluation.md)
