# AgentBound implementation plan

[Current completion plan](#current-completion-plan) · [Product requirements](specs.md) · [Implemented scope](README.md#specification-coverage)

## Original MVP schedule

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

Phase 9 projects policy-filtered capabilities into Neo4j and reports fixture information-flow risks with path evidence. Phase 10 adds a local Next.js dashboard with React Flow for exported graph, audit and approval evidence. Phase 11 adds stateless Streamable HTTP MCP and a Python adapter for OpenAI Responses function calls. Phase 12 adds encrypted Redis-backed artifact state for gateway restart recovery, while PostgreSQL remains authoritative for single-use approval consumption.

## Security runtime expansion

Phases 13–17 add the gateway-owned inference loop, registered MCP proxy, context lineage, managed delegation and multi-agent capability analysis. Phase 18 adds controlled AgentDojo comparisons. Phase 19 adds live operations, reviewer decisions, registry and policy administration, policy replay and telemetry. Phase 20 adds enterprise connectors, deployment isolation, credential rotation, recovery verification and release packaging. See [the product specification](specs.md) for design goals and [the README](README.md) for measured behavior and deployment limits.

## Original release checklist

- Publish a quickstart, policy examples, threat model, evaluation report and known limits.
- Exercise fail-closed behavior, network isolation, replay races and restart recovery in CI.
- Document credential rotation, policy rollback, audit retention and checkpoint verification.
- Decide the open-source license and contribution process before inviting external contributions.

## Current completion plan

Baseline reviewed at `4254743`. Phases 1–20 describe delivered increments. The release criteria are in [specs.md](specs.md), especially [the reference scenario](specs.md#reference-security-scenario) and [the acceptance criteria](specs.md#8-security-evaluation-and-acceptance). Checked items below have local implementation and verification evidence. External validation is tracked separately. The numbering keeps the proposed 21–26 sequence. Each block should ship in small, independently verifiable changes.

### Completion rules

- Before implementing each block, map its requirements to the affected entry points, the allowed case, the refusal or failure case and the observable outcome. Start with a failing regression for the missing guarantee.
- For each item below record the implementation commit, test or reproducible command, environment, result and outstanding limitations. Use separate states for implemented, locally verified, externally verified and blocked. Leave an item open when a required check is skipped.
- Test direct HTTP, Python SDK, MCP and nested model operations wherever applicable. Assert zero **protected effects** at independent receivers for pre-dispatch refusals. Record discovery traffic separately. Verify useful allowed work, including under adversarial context.
- Include migrations, upgrade and rollback behavior, audit events, telemetry, operator controls and minimum usage documentation with each change. Keep raw prompts, credentials and customer payloads out of evidence. Retain the headless path.
- Keep [specs.md](specs.md) authoritative. Any change to the intended capability needs an explicit scope decision. A narrower connector, fixture, manual instruction or passing unrelated test does not close a requirement.

### 21 · Decision context and information flow

Covers §§2–3, 4.3 and 5. Start here because later policy, review and replay all need a reliable account of what influenced the action.

**Gap.** A managed inference preserves its inputs. An independent request can present a previously trusted handle without the document that influenced the choice of destination when its grant lacks mandatory context.

- [x] **21.1** In the Go gateway, introduce an immutable decision record owned by the authenticated tenant, user, agent, task and session. Link each inference turn, prior decision, tool selection, target, payload and artifact to its parents. Record creation, expiry, revisions and a request ID. Bind the record to the normalized operation and current session generation. Clients cannot mint records or choose an earlier, cleaner history.
- [x] **21.2** Capture declared public tasks separately from protected user content, documents, attachments, memory, conversation history, inter-agent messages, MCP results and model output through trusted adapters. Classify unknown inputs conservatively. Validate the provider destination against all visible context before each transfer. Preserve the strictest labels and earliest expiry through selection, transformation and restart.
- [x] **21.3** Require complete influence evidence for sensitive actions on every entry point, including tool arguments, target selection and approved retries. Refuse missing, stale, conflicting, cross-owner or unverifiable evidence. Define explicit checked handoffs and separately authorized release operations with justification, input and output evidence. Ordinary review never changes trust labels.

**Exit test.** Run all six steps of the reference scenario. Include an agent selecting an old clean artifact after reading an untrusted instruction, omitting context on a new request, switching sessions and retrying after restart. Both prohibited receivers must stay at zero. Allow the internal summary and an unrelated, independently authorized clean workflow. An external integration that cannot attest context must not receive influence-sensitive authority.

### 22 · Identity, policy and independent review

Covers §§3, 4.1–4.2, 4.7 and 6. Build on the decision record from 21.

- [x] **22.1** Connect a trusted issuer and registration store for agents, principals, roles, tasks, sessions and grants. Implement issuance and scope changes, session termination, agent disablement, signing key rollover and revocation propagation. Validate delegated authority against every ancestor and the originating user. Check current authority before nested calls and reviewed dispatch. Cover both signed JWTs and OAuth introspection.
- [x] **22.2** Use one canonical action for policy, display, binding and execution. Resolve tenant, owner, permitted purpose, repository, pull request, head revision, target branch, environment, resource and every recipient as applicable. Reject ambiguous arguments and conflicting rules. Version policies and registrations, retain immutable revisions and support audited rollback. Preserve explicit denials through review.
- [x] **22.3** Replace the shared reviewer principal in managed deployments with named authenticated reviewers. Authorize each reviewer for the tenant, action and risk. Enforce separation of duties against the originating person. Display the bound action, risk, labels, actual target, version and expiry. Require attributable reasons and record all transitions, including expiry. Preserve the transactional PostgreSQL single-use check across replicas.

**Exit test.** Exercise narrowed and expanded child grants, revocation of an ancestor, a terminated session, key rollover, an unauthorized reviewer, self-review, changed branch or recipient, a mixed permitted/forbidden recipient list and wrong-tenant records. Each denial must precede the effect. Race approved retries through two gateways and verify one consumption at most. Complete a permitted action with a distinct eligible reviewer.

### 23 · Tool trust and secure execution

Covers §§2, 4.4, 4.6–4.7 and 7. Integrate the policy and approval path from 22 before enabling new effects.

- [x] **23.1** Implement the specified MCP SDK integration and exercise protocol, capability and transport negotiation. Bind remote identity to trusted transport configuration. Bind local servers to approved executable identities and isolated workers with restricted files, credentials, network and resource limits. Validate input schemas and returned content independently.
- [x] **23.2** Retain versioned server identities and canonical definitions. Store quarantine transitions in shared authoritative state. Compare old and observed definitions, require named reapproval and check the current revision before dispatch. Route consequential MCP tools through the same decision, review and broker controls as enterprise writes. Permit autonomous reads only for reviewed operations with read-only downstream rights.
- [x] **23.3** Extend the fixed connectors to cover the policy examples. Include scoped repository reads and issue creation, reviewed merge with target branch and revision preconditions, domain-checked recipient sets, tenant-owned database records, explicitly reviewable deletion and scoped production changes. Keep forbidden repository deletion denied. Where a provider cannot enforce a required precondition, refuse the operation.
- [x] **23.4** Obtain short-lived, least-privileged credentials scoped to operation and principal where supported. Record credential lifecycle metadata. Add shared quotas, expiring single-use operation tokens and durable operation IDs. Model pending, dispatched, confirmed, rejected and uncertain outcomes separately. Reconcile ambiguous results against independent provider evidence before any retry. Keep PostgreSQL authoritative for consumption.

**Exit test.** Change a tool definition during review, restart one of two gateways and verify quarantine on both. Verify isolation of the agent and local worker from broker secrets. Test stale targets, unauthorized arguments, rate limits, credential rotation and both sides of the crash boundary around dispatch. Simulate a lost acknowledgement after receiver acceptance. Demonstrate reconciliation without duplicate execution. Use disposable synthetic services for mutating tests.

### Implementation and local verification for 21–23

Linux arm64, Go 1.27.4, PostgreSQL 16, Redis 7.4, Neo4j 5.26 and synthetic receivers. Run `go test ./... -count=1` and `go vet ./...` with the disposable service variables in the verification workflow and integration tests. Build the gateway and run `PYTHONPATH=sdk/python python3 scripts/verify-agent.py /absolute/path/to/agentbound` against a fresh AGENTBOUND_TEST_APPROVAL_DATABASE_URL. The managed smoke test needs Bubblewrap and user namespaces. Run the Compose check from the README for agent network isolation and restart recovery.

| Item | Implementation | Locally verified behavior |
| --- | --- | --- |
| 21.1 | e2b8e54 | TestManagedInfluence reopens PostgreSQL and refuses stale selection and foreign handles |
| 21.2 | e2b8e54 | TestDerivedFlow, TestDecisionInfluence and TestAgentInference exercise joined labels, tool selection and provider clearance |
| 21.3 | e2b8e54 | TestManagedInfluence checks zero prohibited deliveries, independent clean work, handoff ownership and exact release |
| 22.1 | e39e783 | TestGrantChainAndReview and TestOAuthRolePolicy cover narrowing, expansion, revocation, session termination, disabled agents, introspection and rollover |
| 22.2 | e39e783 | TestCanonicalTarget, TestScopedLeaseAndConditionalWrite and TestPolicyPublishAndRollback check recipient sets, tenant, conditional merge and revision changes |
| 22.3 | e39e783 | TestApprovalLifecycle, TestReviewedMCP and the managed smoke test exercise independent review, competing consumers and replay |
| 23.1 | Phase 23 commit containing this table | TestSDKRejectsUntrustedReplies and TestIsolatedWorker check protocol, identity, content and worker restrictions |
| 23.2 | Same commit | TestSharedTrust, TestReviewedMCP and the managed smoke test check drift, restart, named reapproval and invalidation of stale approvals |
| 23.3 | Same commit | TestEnterpriseBoundary and TestScopedLeaseAndConditionalWrite exercise fixed routes, version checks, token rotation and stale target refusal |
| 23.4 | Same commit | TestOperationRecovery and TestAmbiguousEnterpriseDelivery cover shared limits, dispatch interruption, lost reply, mismatched receipt and confirmation without resending |

External verification remains open for provider tenants, hosted models, deployed issuer permissions, conditional adapters and independent receipt services. The local tests simulate crash states at the transaction boundary. An attestation requires trusted input capture. See [operations](docs/operations.md) for deployment requirements, migrations and recovery. No external mutation was performed.

### 24 · Capability analysis and forensic reconstruction

Covers §§4.5, 4.8 and 5. Capture the facts needed for this work as part of 21–23.

- [x] **24.1** Generate versioned capability snapshots from effective registrations and policies, retaining proposed-profile analysis. Model users, grants, ownership, task boundaries, tool revisions, approved handoffs, transformations and destinations. Report excessive delegation, blocked paths, exposed paths, cycles, unresolved relationships and truncation. Require separate execution evidence for an observed incident.
- [x] **24.2** Link nested calls, approvals, broker attempts, outcomes, credential changes, discovery, quarantine, policy and release events into a trace. Archive versioned rules, reviewed definitions and protected minimum decision facts separately from redacted logs. Maintain independently protected checkpoints and test retention, backup, verified restoration and rollback detection.
- [x] **24.3** Build an offline replay path with no dispatch, provider, credential or approval-consumption capability. Reconstruct historical authority, normalized policy inputs, tool trust, data-flow checks and review eligibility. Return matched, diverged or unverifiable with reasons.

**Exit test.** Compare known safe, blocked and exposed multi-agent profiles before and after a permission change. Replay the original decisions after changing live policy and tool definitions, with network access disabled. Assert zero receiver calls and unchanged approval state. Missing facts must be unverifiable. Altered, missing and rolled-back records must fail verification against an independent checkpoint.

**Local verification in the Phase 24 implementation commit** used Linux arm64, Go 1.27.4, PostgreSQL 16 and Neo4j 5.26 with synthetic inputs.

- 24.1 — TestRegisteredRoutes and TestNeo4jRiskGraph cover registered and proposed paths, graph persistence, permissions, exclusions and cycles. The dashboard browser smoke compares two imported graphs.
- 24.2 — TestAuditLedger checks altered, missing and rolled-back evidence. Run `bash scripts/verify-forensics.sh` to archive the retained chain, restore a disposable database, verify the independent checkpoint and replay a reviewed operation in a network namespace.
- 24.3 — TestReviewedMCP changes live policy and pins, checks all three verdicts and verifies unchanged receiver count and approval state. TestManagedInfluence checks historical delivery judgments. External checkpoint custody and production backup retention remain deployment responsibilities.

### 25 · Operator console and deployment

Covers §§2, 6–7. Use the authoritative services from 21–24.

- [x] **25.1** Add authenticated event streaming with resumable cursors, paginated historical search and explicit stale or degraded status. Show verified identity, risk, applicable rules, labels, influence, approval history and final outcome. Add graph snapshot comparisons, tool definition diffs, quarantine history, replay and redacted export. Independently authorize evidence, policy, registry and review actions on the server.
- [x] **25.2** Complete headless registration, delegation, discovery, action submission, review resumption and trace correlation through documented API and SDK flows. Support versioned configuration and migrations. Ensure the same decisions with the console unavailable.
- [x] **25.3** Extend Redis beyond encrypted artifacts for expiring session and replay state plus short-lived approval lookups. Never use cache state as authority to dispatch. Verify loss and recovery cannot revive permissions. Add dependency-specific telemetry and bounded readiness checks. Exercise encrypted transport and storage, restricted egress, host and filesystem isolation, secret rotation, multi-replica recovery and checked release artifacts on ARM64.

**Exit test.** Run browser and headless clients against the same live ledger. Check each role against both permitted and forbidden endpoints. Disconnect and reconnect the console, restore stale cache data, interrupt required dependencies and exhaust capacity. Confirm no extra authority, missing-event silence or secret exposure. Verify release checksums and deployment recovery.

**Phase 25 local evidence.** Linux ARM64, Go 1.27.4, PostgreSQL 16, Neo4j 5.26 and Redis. TestEventResume checks cursor continuity and stale ledger rejection. scripts/verify-agent.py uses separate operator identities, an SDK-published grant chain, graph preflight and two gateways. Set AGENTBOUND_TEST_BROWSER=1 with dashboard/out built for the same-ledger Chromium reconnect check. TestCacheCannotRestoreApproval, TestRedisArtifactSharing, TestDependencyDeadline and TestCapacityDenial exercise stale hints, encrypted artifacts, outage and capacity. The release and Compose scripts verify checksums, isolation and recovery. Production infrastructure and host secret custody remain operator responsibilities.

### 26 · End-to-end acceptance and evaluation

Covers §§5, 8 and 9. Reuse §8 as the release checklist. Do not substitute a benchmark score for a security invariant.

- [x] **26.1** Map every threat in §5 to a protected effect, matched benign control, expected policy outcome, independent observation and regression. Run the §8 deterministic invariants in CI, including multi-replica approval and quarantine, crash recovery, dependency loss, isolation, historical replay and audit manipulation.
- [ ] **26.2** Keep the scripted AgentDojo suite. Add a separately authorized model-backed evaluation with matched model, tasks, tool rights, data and budgets across all four defenses. Use synthetic data and instrumented receivers in every arm. Record proposal generation, intervention, observed effect, leakage and task utility independently. Validate real integrations in isolated test tenants with least privilege.
- [x] **26.3** Publish unique case counts, repetitions, model and provider versions, policy and tool revisions, sample sizes, uncertainty, exclusions, failures, false positives, clean and attacked utility, per-stage and end-to-end p50/p95 latency, and matched CPU and memory overhead. Link reproducible evidence and research attribution.
- [x] **26.4** Demonstrate one complete deployment from registration and preflight graph analysis through permitted work, containment, independent review, dispatch, trace reconstruction and offline verification. Record outstanding deployment assumptions. Mark the project complete only when the required evidence exists.

**External dependencies.** Real-model measurement needs an authorized model endpoint and budget. Provider-specific verification needs isolated service tenants and scoped credentials. Independent checkpoint custody needs storage outside the runtime trust boundary. Continue all local implementation and synthetic checks independently. Keep any unexecuted external checks explicitly open.


**Phase 26 local acceptance.** The [acceptance matrix](docs/acceptance.md) links each threat to its denied effect and permitted control. The [paired run](docs/paired-results.json) contains 100 local observations on Linux ARM64 with PostgreSQL 16. The release workflow runs the synthetic checks. The managed demonstration exercises registration, graph preflight, SDK and browser, approval, containment, two replicas, restore and isolated replay. See [method and exclusions](docs/evaluation.md#paired-managed-evaluation).

26.2 remains open for external verification. The model adapter and budget controls are implemented and exercised with a stub. The requested local-only scope excludes hosted model calls, provider test tenants and external checkpoint custody. No production acceptance is claimed.
