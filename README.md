# AgentBound

AgentBound is a zero-trust security runtime for AI agents. It mediates tool calls using scoped identity, deterministic authorization, data provenance and MCP tool integrity checks. The runtime assumes that an agent may be compromised.

## Project status

The gateway authenticates signed agent delegations, evaluates scoped calls with embedded OPA/Rego, and verifies the MCP tool definition and argument schema before execution. The synthetic MCP fixture runs over stdio without a network listener.

```sh
export AGENTBOUND_ISSUER=agentbound-local
export AGENTBOUND_DELEGATION_KEY="$(openssl rand -hex 32)"
docker compose up --build -d
PYTHONPATH=sdk/python python3 scripts/smoke.py
docker compose down
```

With the same environment, `go run ./cmd/agentbound` runs the gateway locally. Run `go test ./...` to verify authorization and dispatch.

Send `POST /v1/invoke` with a bearer token, `X-AgentBound-Session`, and JSON fields `tool` and `arguments.resource`. The gateway requires an HS256 token with type `agentbound-delegation+jwt`, the configured issuer, audience `agentbound-gateway`, expiry, agent subject, delegated user, session ID, and exact tool/resource scopes. The request session must match the signed session. The embedded policy permits known fixture and information flow operations. The smoke script acts as both issuer and client for local testing. In a deployment, only the trusted issuer and gateway receive the signing key, and the agent receives its scoped token.

Install the SDK with `python3 -m pip install ./sdk/python`. Use `AgentBoundClient(base_url, token, session).invoke("fixture_read", {"resource": "public/welcome"})` for application calls.

A changed tool definition quarantines the fixture for the life of the gateway process. The configured pin is checked again on startup's first authorized call. After reviewing a new definition, compute its pin with `go run ./cmd/agentbound tool-pin < reviewed-tool.json`, set `AGENTBOUND_TOOL_PIN`, and restart the gateway. Persistent quarantine across restarts is outside this phase.

## Information flow

Use `flow_read` with a fixture source to get an opaque artifact handle. Pass handles in `arguments.inputs` to `flow_model` on `model/local` or pass one handle to `flow_deliver` on a named sink. Each operation still needs a matching delegation scope.

The local model fixture runs inside the gateway. Handles inherit the highest confidentiality, lowest integrity, and combined source provenance of their inputs. Raw content stays inside the runtime and authorized synthetic sinks. The internal sink accepts confidential artifacts, the external sink accepts public artifacts, and the trusted sink also requires trusted integrity. In-memory handles are bound to the signed user, agent, and session and expire with their source artifacts or delegation. The default in-memory store loses handles on gateway restart.

## Reviewed delivery

Enable the isolated PostgreSQL and credentialed sink with the optional Compose file. Keep the reviewer credential separate from agent tokens and the sink credential.

```sh
export AGENTBOUND_POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export AGENTBOUND_REVIEWER_TOKEN="$(openssl rand -hex 32)"
export AGENTBOUND_SINK_TOKEN="$(openssl rand -hex 32)"
docker compose -f compose.yaml -f compose.approvals.yaml up --build -d
PYTHONPATH=sdk/python python3 scripts/smoke.py
```

A scoped `flow_deliver` call to `sink/reviewed` returns an approval ID. A reviewer reads `GET /v1/approvals/{id}` with the reviewer bearer token, inspects the operation, then sends `POST` to the same URL with the reviewed digest quoted in `If-Match`. The agent retries the original arguments with `X-AgentBound-Approval` or the SDK’s `approval_id` parameter. PostgreSQL consumes the approval before dispatch. A failed or ambiguous delivery still consumes it. The approval record persists across restarts, while in-memory artifacts become invalid after a gateway restart.

Set `AGENTBOUND_TEST_APPROVAL_DATABASE_URL` to a disposable PostgreSQL database to include the expiry and concurrent replay check in `go test ./...`.

## Audit trail

The approvals deployment enables PostgreSQL auditing. To use a separate database or enable auditing without approvals, set `AGENTBOUND_AUDIT_DATABASE_URL`. The gateway returns `X-AgentBound-Request-ID` on audited responses. The ledger records decisions, attempted operations, and outcomes, with keyed fingerprints for arguments, artifacts, and approval IDs. It excludes raw tool inputs and results and credentials.

Use the audit CLI from a trusted operator environment with database access.

```sh
go run ./cmd/agentbound audit trace "$request_id"
go run ./cmd/agentbound audit checkpoint > checkpoint.json
go run ./cmd/agentbound audit verify checkpoint.json
```

Save checkpoint files outside PostgreSQL in trusted storage. Supply the previous checkpoint to `audit checkpoint previous.json` when exporting a successor. Verification detects changes up to the anchored event. Activity after that event needs a later trusted checkpoint for the same protection. If an attempt cannot be recorded, dispatch is blocked. An outcome write failure can occur after execution, so reconcile the request ID before retrying a side effect.

## Verification

Run `go test ./...` and `go vet ./...` for local checks, or `bash scripts/verify-compose.sh` for the full isolated deployment smoke check. See the [evaluation results](docs/evaluation.md) and [operations notes](docs/operations.md).

## Build packages

With Go, Python, `setuptools`, and `wheel` installed, run `bash scripts/build-release.sh dist`. This produces Linux ARM64 and AMD64 gateway binaries, the Python SDK wheel, and `SHA256SUMS`. CI uses the installed wheel for the Compose smoke check and uploads the verified packages to the workflow run.

The gateway exposes `GET /readyz` for local readiness checks. It returns HTTP 204 when configured databases are reachable and HTTP 503 when checks fail. Compose uses the same check for the gateway health status.

## Capability risk graph

```sh
export AGENTBOUND_NEO4J_PASSWORD="$(openssl rand -hex 16)"
docker compose -f compose.graph.yaml up -d
go run ./cmd/agentbound graph examples/graph-profile.json
```

Run the command once Neo4j is ready. It projects an operator-supplied profile through the embedded policy, stores a snapshot in Neo4j, and reports direct and model-mediated paths that violate runtime confidentiality or integrity limits. Findings list the source, tools, destination, and blocking controls. Reviewed destinations also show the approval requirement.

The analysis uses configured fixture capabilities and does not invoke tools or alter gateway authorization. Snapshots contain capability metadata only. Set `AGENTBOUND_NEO4J_URL` to use a different Neo4j endpoint.

## Dashboard

```sh
cd dashboard
npm ci
npm run dev
```

Open the local URL and select **Import evidence**. The dashboard reads a graph report from `agentbound graph profile.json`, a JSONL trace from `agentbound audit trace REQUEST_ID`, or a saved approval JSON from the reviewer endpoint. Imports stay in the browser tab. Approval records show the state at export time and the dashboard requires no gateway credentials.

Run `npm test` and `npm run build` from `dashboard/` to verify the parser and build the static site. To exercise the deployed UI, install Chromium with `npx playwright install chromium` and run `npm run test:browser` against the built export.

## Additional integrations

The gateway defaults to MCP over stdio. To use the isolated Streamable HTTP fixture, set `AGENTBOUND_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"` and run `docker compose -f compose.yaml -f compose.mcp-http.yaml up --build` with the usual gateway environment. The HTTP client supports stateless JSON responses for the pinned tool and applies the same authorization, definition pinning, and argument schema checks as stdio. SSE and stateful MCP sessions are outside this integration.

For OpenAI Responses function calls, use `agentbound.openai.invoke_response_tool(client, item.model_dump())`. It sends each proposed call through the gateway and returns a `function_call_output` item after success. The adapter makes no model API calls. Run `AGENTBOUND_VERIFY_MCP_HTTP=1 bash scripts/verify-compose.sh` to check the HTTP integration end to end.

## Shared artifacts with Redis

Add `-f compose.redis.yaml` to the Compose command and set `AGENTBOUND_ARTIFACT_REDIS_PASSWORD="$(openssl rand -hex 32)"`. The gateway encrypts artifacts before storing them in Redis. Gateways sharing the same artifact database and delegation key can resume a flow after a gateway restart while the artifact and delegation are valid. PostgreSQL still consumes approvals and prevents a second delivery.

For a standalone gateway, use `AGENTBOUND_ARTIFACT_REDIS_URL`. Use a dedicated password-protected Redis database and `rediss://` outside the isolated demo. Loss of Redis data or rotation of the delegation key invalidates existing handles. The demo Redis deployment is ephemeral.

## Design

The gateway validates each operation and controls access to downstream credentials. It can allow, deny or pause a request for human approval. Information flow policies limit which destinations may receive derived data, and audit records explain each decision. The capability graph surfaces risky combinations of authorized tools.

- [Implementation plan](PLAN.md)
- [Architecture and policy contract](docs/architecture.md)
- [Threat model and invariants](docs/threat-model.md)
- [Evaluation and references](docs/evaluation.md)
