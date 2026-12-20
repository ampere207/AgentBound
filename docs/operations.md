# Operations

- Use the approvals Compose file for the full demo. PostgreSQL and the reviewed sink share an internal network with the gateway. Only the gateway publishes a loopback port. Set `AGENTBOUND_HOST_PORT` to override port 8080.
- The gateway consumes short-lived delegation tokens. Give agents only their scoped token. Store the issuer key, reviewer token, database password, and sink credential separately from agent configuration. Rotate the sink credential on the gateway and sink together. Replacing the issuer key invalidates existing tokens. Deploy with TLS when exposing the gateway beyond the local demo.
- Save trusted audit checkpoints outside PostgreSQL. See the README for trace reconstruction and checkpoint verification. Protect database backups and checkpoint history independently. Keep archived ledger history available for verification. Deleting old events from the live chain breaks historical verification.
- Roll policy and MCP pins back by redeploying reviewed code and configuration. Inspect `tool_quarantined` before changing an MCP pin. A gateway restart clears in-memory artifacts. With the Redis option, valid handles survive gateway restarts. Audit and approval rows remain in PostgreSQL in either mode.
- Use `bash scripts/verify-compose.sh` for a disposable deployment. For a persistent deployment, `docker compose -f compose.yaml -f compose.approvals.yaml down` stops services while retaining the database volume.

### Protected agent inference

Configure the gateway with AGENTBOUND_MODEL_URL (full OpenAI-compatible chat completions endpoint, HTTPS or loopback), AGENTBOUND_MODEL_NAME and AGENTBOUND_MODEL_TOKEN. AGENTBOUND_MODEL_CLEARANCE defaults to public. Raise to internal or confidential only for an authorized provider. Grant flow_model on model/agent plus explicit flow_read scopes. Use a Python client timeout of 95 seconds and call `client.run_agent("Summarize the permitted sources", [handle])`. Only public instructions belong in task. Pass protected context by handle. The gateway performs at most four scoped reads and five inference turns. Provider credentials stay server-side. Results are untrusted artifacts. Use a separate provider without hidden conversation state. The deterministic model/local is unchanged.

### MCP proxy

Set AGENTBOUND_MCP_REGISTRY to a trusted JSON file. Example for a reviewed public read service:

```json
{"state":"/var/lib/agentbound/mcp","servers":{"docs":{"read_only":true,"name":"agentbound-fixture","url":"http://127.0.0.1:8082/mcp","token_env":"DOCS_TOKEN","pins":{"fixture_read":"f692fdb7a886522780203e825e0ff6c61a23be96511bcc59b48bef556ec6b08d"}}}}
```

Supply a separate 32-byte hex bearer secret per HTTP server, or replace url and token_env with command (an argv array starting with an approved absolute executable). Register only trusted constrained tools. Grant mcp_call on docs__fixture_read. Send authenticated JSON-RPC POSTs to /mcp with the delegation and X-AgentBound-Session. Discovery exposes scoped pinned tools only. The generic invoke form uses resource and params. The proxy handles stateless JSON and newline stdio. Keep the registry state directory protected. The managed gateway shares quarantine in audit PostgreSQL. Use the named review procedure below. The offline mcp-reapprove command affects legacy markers only.

### Managed context

Grant flow_ingest on context/document, context/memory or context/message. Use `doc = client.ingest(retrieved_text)`, `memory = client.ingest(previous_text, source="memory")` and `client.run_agent("Summarize", [doc["artifact"], memory["artifact"]])`. Ingested text is confidential and untrusted. The 4096-byte invocation limit applies. Registered MCP calls now return artifact metadata, including through /mcp. MCP output is untrusted and defaults to confidential. Optional per-server labels map reviewed tool names to confidentiality integers 0–3. Use only within approved service classifications. Results contain parent IDs for lineage, never raw model or registered tool content.

A trusted issuer can bind previous context handles to the signed context array of a new grant for the same owner. Model and delivery operations add those mandatory influences even if the caller omits them. Such grants cannot invoke raw tools. Keep aggregate context within eight references. Redis retains lineage and parent references for the artifact lifetime.

### Managed access

Set AGENTBOUND_ACCESS_POLICY to an operator-owned JSON file like examples/access.json. Bindings map exact tenant, agent and user triples to roles. Each role rule matches task, tool and resource. Explicit deny wins over allow. MCP allow rules enumerate every permitted argument and allowed values, including complete nested values. Omitted or extra arguments fail. Scope and embedded policy still apply. Require tenant, task and unique jti claims in managed mode. Replace the file atomically to change roles or revoke a token ID or session ID. Each decision reads the active policy and binds approvals to its digest. Invalid configuration blocks execution. Protect revision history and distribute identical configuration to each replica.

For OAuth 2.0 set AGENTBOUND_INTROSPECTION_URL to an HTTPS authorization server, AGENTBOUND_CLIENT_ID and AGENTBOUND_CLIENT_SECRET. The gateway uses authenticated token introspection in place of local JWT verification. Require active=true and the same iss, aud, sub (agent), user, sid, tenant, task, jti, exp, and scopes (array of tool and resource pairs) claims as managed delegations. The authorization server owns issuance and refresh. Introspection failure denies access. The gateway still needs its independent delegation key for artifact and audit keys. Keep grants short-lived. Revocation applies at subsequent evaluations and does not roll back an in-flight effect.

### Capability analysis

Run `agentbound graph --local examples/team-graph.json` to analyze declared capabilities without Neo4j. Omit --local to persist the snapshot, principals and possible transfers in Neo4j. Use `agentbound graph diff before.json after.json` to compare findings from complete exports. Analysis uses the active access configuration and scoped discovery of pinned MCP definitions. Discovery contacts configured servers but never requests tool execution. Managed profiles must include tenant, user and task. Agent aliases are unique per report.

Handoffs describe proposed same-tenant transfers for analysis. They confer no execution rights. The search follows simple paths across up to 16 agents and 128 effective capabilities. It stops at eight nodes per path, 20,000 edge visits or 500 findings. Check truncated and warnings before interpreting results. Review configuration changes and runtime evidence separately.

Run `go build -o /tmp/agentbound ./cmd/agentbound` and `PYTHONPATH=sdk/python python3 scripts/verify-agent.py /tmp/agentbound` from the repository root for an isolated loopback check of registered stdio MCP, the inference client and role policy. It uses a synthetic provider and temporary test credentials.

To allow autonomous retrieval, add `"agent_reads":{"fixture_read":{"resource":"public/welcome"}}` to the docs registry entry. Only opt in reviewed read-only operations. The model selects the namespaced resource through flow_read. Arguments come from the operator configuration and cannot be changed by the model. Each read re-enters normal invocation with the originating credential and creates an untrusted parent artifact. Require the corresponding mcp_call grant, role arguments and provider clearance. The selection of a tool can itself reveal information, so expose only destinations trusted for the task.

## Live operations

Build the static console with Node 24 using `cd dashboard && npm ci && npm run build`. Set `AGENTBOUND_DASHBOARD_DIR` to the absolute path of the trusted dashboard/out directory on the gateway and enable PostgreSQL audit. Serve the operator origin only through loopback or a trusted HTTPS reverse proxy. Restrict /v1/ops/ and /v1/approvals/ to a management network. The public static shell has no embedded credentials. Use **Live operations** with one distinct 32-byte random hex token per role.

| Gateway setting | Authority |
| --- | --- |
| AGENTBOUND_OBSERVER_TOKEN | Read redacted ledger records, export the latest 200 events, verify a trusted checkpoint, replay embedded policy and view 24-hour or seven-day statistics |
| AGENTBOUND_REVIEWER_TOKEN | Inspect approval bindings and submit digest-conditional decisions. POST with no query approves for SDK compatibility. Use ?action=reject while pending or ?action=cancel after approval and before consumption |
| AGENTBOUND_TOOL_ADMIN_TOKEN | Inspect pins and quarantine markers. Reapprove only when the configured digest matches live discovery |
| AGENTBOUND_POLICY_ADMIN_TOKEN | Replace AGENTBOUND_ACCESS_POLICY with validated JSON using the active revision as precondition. Use a single publishing gateway and an operator-owned writable directory. Back up the version archive and use the rollback endpoint below |

Polling runs every four seconds. The view clears on connection failure. Counts cover invocation outcomes including failed requests. Latency measures policy evaluation only. Inspect status as well as decision since an allowed call may fail downstream. Search by approval or artifact fingerprint to correlate related events. Replay reads protected historical facts. Missing facts and unsupported rule revisions are unverifiable. It never replays inference, effects or approval consumption. Verify the ledger against an independent anchor before relying on its facts. The shared reviewer token applies to the isolated demo only. Keep it separate from agent and issuer environments.

Set OTEL_EXPORTER_OTLP_ENDPOINT and OTEL_SERVICE_NAME=agentbound for OTLP HTTP traces and duration histograms. Use an isolated collector with TLS. Route groups, status codes, policy decisions and elapsed time are exported. Readiness traffic reflects dependency failures. Telemetry loss does not authorize actions or replace durable audit.

## Enterprise operations

Start with [examples/connectors.json](../examples/connectors.json). Copy only the operations you need into a gateway-owned catalog and set AGENTBOUND_CONNECTORS to its path. Use AGENTBOUND_ACCESS_POLICY and a PostgreSQL audit database. Add the exact tool and alias to both signed scopes and the role for the intended task. Configure AGENTBOUND_APPROVAL_DATABASE_URL and AGENTBOUND_REVIEWERS for managed writes. The demo sink and its credential can be omitted in connector mode.

| Catalog kind | Operation |
| --- | --- |
| document, mail_read, github_read, postgrest_view, cloud_read | GET one fixed UTF-8 resource over HTTPS. Use a restricted database view, bounded document endpoint or metadata resource. Response must be HTTP 200, nonempty and at most 32 KiB. No pagination, caller-selected filters or arbitrary SQL |
| graph_send | POST a fixed subject, reviewed text and all configured recipients to a Microsoft Graph sendMail endpoint. HTTP 202 means accepted for processing |
| github_merge | PUT the configured head SHA, target branch and base revision through a conditional-v1 adapter. Require HTTP 200 and merged=true |

Mount a separate read-only token file for each operation. Files must be regular, readable by the gateway UID and inaccessible to group and other users. Have the identity provider or secret manager atomically replace each short-lived bearer credential before expiration. Use the same least-privileged downstream identity across rotations. Readiness checks file access and format. The connector rereads credentials for each dispatch. Bound egress at the network layer and disable redirects at the upstream reverse proxy too. Query strings, embedded URL credentials and client-selected endpoints are rejected. Managed per-minute quotas use one PostgreSQL counter per alias across replicas.

`client.read_enterprise("records")` needs flow_read on enterprise/records. Ordinary reads produce a confidential, untrusted artifact. A provider with confidential clearance may request this read in an agent turn. `client.request_action("notify", handle)` needs flow_deliver on enterprise/notify. Each write requires one public, trusted artifact and independent review. For a merge the handle supplies supporting provenance only. For email the artifact supplies the body. For a real public release document, have a trusted operator review the exact UTF-8 bytes for public disclosure and integrity, then set reviewed_public_sha256 on its document entry to the SHA-256 hex digest of those bytes. Only an exact match creates a public, trusted source. Drift denies the read. Compare public_content_sha256 on the review binding with the approved content digest. The demonstration public fixture can also exercise this path. The gateway never promotes an enterprise read or real model reply to trusted. Check the actual recipient, URL, SHA, principal, task and provenance in the review. Resubmit with approval_id after approval. A new destination or catalog revision requires a new review.

### Recovery

1. Stop dispatch during restore. Restore a consistent PostgreSQL backup containing ledger and approval state. Verify against the latest independently stored checkpoint. Refuse a truncated history and reconcile all newer operations before restarting. Never restore consumed permissions to active use. Invalidate unresolved approvals after rollback and require fresh review.
2. Restore the reviewed policy, connector catalog and quarantine volume. Validate credential permissions and rotate exposed credentials. Use a dedicated encrypted volume and authenticated TLS for production databases. The disposable Compose stack uses isolated plaintext service networks.
3. Treat attempts without outcomes and consumed approvals with failed replies as indeterminate. Use the approved operation ID sent as Idempotency-Key, destination, timestamp and independent provider evidence to reconcile. A provider may ignore the key. Do not submit a second action until the previous outcome is known.
4. Confirm readiness and run a synthetic permitted and denied request. A lost Redis store invalidates handles. Recreate source context and obtain new authorizations. Never fabricate missing lineage.

After building dashboard/out, add compose.operations.yaml to the approvals deployment and set AGENTBOUND_OBSERVER_TOKEN. For disposable testing use AGENTBOUND_VERIFY_CONSOLE=1 with scripts/verify-compose.sh. AGENTBOUND_VERIFY_BINARY accepts a locally built static Linux binary matching the Docker host. The isolation probe runs as an unprivileged agent on the internal agent_only network without service credentials.

## Managed decision history (21)

Managed gateways use AGENTBOUND_ACCESS_POLICY and PostgreSQL audit. Startup adds agentbound_sessions and agentbound_decisions. Before upgrading, drain sessions and revoke old grants. All replicas must share the database, stable issuer, policy and encrypted artifact store. Never restore just one table. An interrupted writer leaves a busy reservation. Investigate the request, terminate the session and issue a fresh independently verified session. Do not clear the reservation to reuse the old grant. Drain and revoke before rolling back binaries.

The trusted issuer may set attested=true only for integrations with complete context capture. A public task must match public_task_sha256 (hex SHA-256 of the exact task UTF-8 bytes). Otherwise managed inference treats task text as confidential and untrusted. Use SDK ingest with document, user, attachment, history, memory or message. Use unknown for other protected text. Binary inputs must be extracted by the trusted adapter before submission. Unseen off-platform context is outside this boundary.

For a checked handoff add a named entry to the access policy transfers object with tenant, agent, user, session, task and a short reason code. Authorize flow_transfer for the sender and flow_receive for the destination binding on that exact alias. The sender needs the matching scope, one input and a distinct same-tenant destination session. Relay the returned opaque handle to its registered owner. Ordinary transfers preserve restrictions. Only an operator-approved release_sha256 on that entry permits exact reviewed bytes to become public and trusted in the recipient session. Protect access to release rules as declassification authority.

## Registered authority (22)

Upgrade managed deployments together. Add a grants object to the access policy keyed by jti. Each value is the exact delegation JSON with iss, aud, sub, user, tenant, task, sid, jti, nbf, exp and scopes. Match the issuer, agentbound-gateway audience and live role bindings. Registration and session changes use the same atomic policy publication as roles. Use a new ID when changing scopes. Set parent to a registered grant ID for narrower delegated scopes within the same owner and session. The limit is 16 links and one hour per grant. Use revoked_tokens, revoked_sessions and disabled_agents for immediate withdrawal. Never reuse session IDs. Issuers must generate globally unique grant IDs. OAuth introspection must return matching registered claims.

For signed grants, set AGENTBOUND_KEY_RING to a mode 0600 file containing active (key ID) and keys (key ID to 32-byte hex signing key). Supply an independent AGENTBOUND_DELEGATION_KEY for artifact and evidence protection. From the trusted issuer run `agentbound issue GRANT_ID` and deliver stdout privately. Add the new key before changing active, overlap only during migration and remove the retired key. Never publish the ring or tokens. See scripts/verify-agent.py for an isolated registration and issuance example. Set AGENTBOUND_TEST_APPROVAL_DATABASE_URL to a disposable PostgreSQL database for that script.

For managed approvals remove AGENTBOUND_REVIEWER_TOKEN and set AGENTBOUND_REVIEWERS to a protected JSON array. Each entry has name (the same canonical identity used by the issuer), tenant, risk ("high"), resources (exact aliases) and token_sha256 (lowercase SHA-256 hex of a dedicated random 64-character hex token string). Supply X-Review-Reason as verified, risk or withdrawn. The gateway refuses the initiating user and agent. The fixture-only shared reviewer remains available without managed access. Inspect agentbound_review_history for decisions and expirations.

Policy publication archives the previous and new policy in agentbound_versions. Use POST /v1/ops/rollback with the desired archived revision as the body and the current revision in If-Match. Audit and restrict this authority. Inspect revoked grants before rolling back. Publish from a single writer to shared storage. Drain active requests before schema rollback and retain security evidence.

## Tool trust and dispatch (23)

**Upgrade.** Drain old gateways and back up both databases. Startup adds tool history and quota tables to audit PostgreSQL and delivery columns plus the agentbound_operations view to approval PostgreSQL. Old consumed rows start uncertain. Inspect old quarantine files before serving traffic. A managed discovery imports an existing marker into shared quarantine. Run discovery for all migrated tools before enabling other replicas. Keep old binaries offline during recovery. Restoring just the approval table can re-enable a consumed request.

**Registration.** Use a different server identity and read-only credential for autonomous reads. Set read_only to true and enumerate fixed agent_reads. On a consequential server omit read_only and list every pinned tool in writes. Supply a named reviewer file and approvals database. Allow exact parameters in the role. Submit through /mcp or client.mcp_call and resubmit with approval_id only after review. The reviewed request includes the server configuration fingerprint and registry revision. Tool calls receive the operation ID as MCP metadata under agentbound/operation.

For stdio set command to an absolute executable plus fixed non-secret arguments and executable_sha256 to the reviewed file digest. Use Linux with /usr/bin/prlimit, /usr/bin/bwrap and unprivileged user namespaces. Prefer a static executable. Workers get a read-only root, the approved binary, minimal device and runtime files, isolated network, empty environment and resource limits. The minimal gateway container lacks these host utilities. Use a separate registered HTTP service there. HTTP requires HTTPS beyond the isolated demo. The SDK negotiates protocol 2025-11-25 and tools capability. Unsupported session headers, streaming replies and unsupported content types fail closed.

**Drift.** Set AGENTBOUND_TOOL_ADMIN_NAME and its dedicated AGENTBOUND_TOOL_ADMIN_TOKEN. As this administrator POST the plain namespaced tool alias to /v1/ops/history to inspect changes against the last accepted version. History returns field digests and server identity. Inspect the actual definition separately in a trusted environment. Compute its digest with `agentbound tool-pin NAME < definition.json`. Deploy the reviewed catalog on all replicas. POST the alias to /v1/ops/reapprove with the unquoted digest in If-Match. Reapproval performs live discovery and leaves the previous versions in agentbound_tool_history. Request fresh action review after drift.

**Enterprise contracts.** github_issue posts a reviewed public body to the configured repository and expects 201. record_delete uses DELETE and cloud_change uses PATCH with environment, resource and reviewed change. Both expect 204. A conditional-v1 service must atomically check the quoted If-Match target revision, ownership and purpose, plus branch and head SHA for a merge. A stale target returns 412 without mutation. Use only trusted adapters meeting this contract. There is no repository deletion operation.

**Credentials.** An optional HTTPS credential_url exchanges the file bearer for a short lease. The POST body carries tenant, principal, purpose, operation, destination and connector revision. The trusted issuer must enforce those restrictions. Return JSON with token, matching revision and expires in Unix seconds within five minutes. The ledger stores a keyed token fingerprint and lease expiry. Without exchange use externally rotated scoped files. Shared quotas apply before dispatch.

**Recovery.** Inspect agentbound_operations by approval ID. Consumption changes pending to dispatched before the remote call. Lost replies, Graph acceptance without completion and dispatches older than two minutes need independent evidence. The gateway blocks outstanding copies of the same bound request. Keep the original ID. Set AGENTBOUND_APPROVAL_DATABASE_URL, AGENTBOUND_EVIDENCE_URL and a separate random 32-byte hex AGENTBOUND_EVIDENCE_TOKEN. Run `agentbound reconcile ID`. The independent HTTPS endpoint must authenticate the bearer and return the requested id, a terminal status of confirmed or rejected and a 64-hex receipt from GET on its configured path followed by /ID. Reconciliation never calls the mutation endpoint. An inconclusive result stays blocked. A rejected operation requires new authorization. Do not create a different submission to circumvent a pending investigation.

## Capability snapshots and forensics (24)

Set AGENTBOUND_ISSUER and AGENTBOUND_ACCESS_POLICY to the managed deployment configuration. Supply the same connector, MCP, audit and model configuration used by the gateway. Run `agentbound graph --local --registered > before.json`. Omit --local to persist the projection in Neo4j. Repeat after the change and run `agentbound graph diff before.json after.json` or import both reports in order in the dashboard. A profile file in place of --registered models a proposal.

Registered paths use grant IDs to distinguish different sessions of one agent. Check excluded grants, cycles, warnings and truncation. A transfer needs a same-tenant receiver matching the configured task, session, principal and receive permission. A conditional release cannot be assumed to match a particular payload. Blocked paths identify the failing control. Exposed paths identify permitted public egress. Neither establishes that a tool ran. Use the ledger and provider receipts for that question.

**Upgrade and access.** Drain writers and back up PostgreSQL. Startup adds agentbound_facts and reviewer evidence. Existing events remain verifiable but lack historical replay inputs. Preserve both tables and the ledger when rolling back. Restrict read access to the evidence service and authorized investigators. PostgreSQL revokes public access to facts. Use encrypted storage and backups, a separate read-only investigator database role and a restricted export directory. Never import a protected archive into the dashboard. It can contain applicable grant chains, policy arguments, reviewed metadata and artifact identifiers.

**Investigation.** Run `agentbound audit trace REQUEST_ID` for redacted events linked by parent request, session predecessor, approval fingerprint and relevant policy or tool revisions. Discovery can occur without execution. Dispatch records intent, and a lost acknowledgement still requires provider evidence.

```sh
umask 077
agentbound audit archive case.abarchive > checkpoint.json
agentbound audit verify checkpoint.json
agentbound replay case.abarchive checkpoint.json REQUEST_ID
```

Export refuses to overwrite an archive. Transfer the checkpoint immediately to independently administered immutable storage and fetch the trusted copy for replay. Retain earlier checkpoints and verify the latest independent one before accepting a successor. A checkpoint generated by an already compromised writer cannot establish completeness. Replay reads only the archive and checkpoint. It checks the entire ordered chain, historical grant validity, recorded rules, applicable tool definitions, data labels and review binding. It never needs service credentials. A matched result reproduces the authorization judgment. Diverged means the reconstructed judgment differs. Unsupported binaries, missing facts, redacted arguments and failures outside the captured checks can be unverifiable.

**Retention and restoration.** Keep the complete sequence and facts for the investigation window and any legal hold. Never prune a chain prefix. Seal the full ledger before rotating to a fresh ledger identity. Retain the matching gateway binary, consistent PostgreSQL dump and checkpoint for each generation. Restore into an isolated database, verify against the independent checkpoint before serving reads, and reconcile later effects separately before allowing writes. An archive is for investigation only. It cannot restore operating permissions. Run `bash scripts/verify-forensics.sh` on Linux with PostgreSQL tools, Bubblewrap and user namespaces to exercise a disposable backup, restore and network-isolated replay.
