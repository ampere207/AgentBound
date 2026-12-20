# AgentBound — Zero-Trust Security Runtime for Agentic AI

*Never trust the agent. Verify every action.*

## 1. Product purpose

AgentBound is a model-agnostic runtime that governs how autonomous AI agents use tools, access data and exercise delegated authority. Its central security assumption is that **an attacker may already control the agent's next decision**. Even an authenticated agent acting for an authorized user must never be the final authority over its own actions.

A user can directly manipulate a model through a prompt. An external party can indirectly influence it through retrieved documents, email, persistent memory, tool descriptions or tool results. An agent can then use legitimate credentials to perform an unintended action. The security boundary must hold even when every model-generated argument is syntactically valid and the model insists that the operation is safe.

AgentBound combines agent identity, deterministic policy enforcement, information-flow control, MCP security, credential isolation, human authorization and forensic evidence in one execution path. Two capabilities distinguish the product.

- **Information-flow-aware authorization** determines whether data and instructions from particular sources may influence a specific operation, including after intermediate model calls.
- **Cross-tool capability analysis** identifies dangerous combinations of permissions, data access and trust relationships before an agent is deployed.

The product serves AI application developers integrating agents, security engineers defining controls, reviewers authorizing high-impact actions and investigators reconstructing incidents. Developers can operate the runtime through the SDK, configuration and gateway without the dashboard.

## 2. Security boundary

### Protected assets and trust assumptions

Protect sensitive context, downstream credentials, delegated privileges, consequential operations and the integrity of security evidence. Treat the agent process, model outputs, proposed arguments, external content, MCP metadata and tool responses as potentially hostile.

The trusted computing base includes the identity issuer, gateway, policy administration, trusted context collector, credential broker, authoritative state stores and deployment isolation. Trust a downstream service only for the identity, behavior and data handling explicitly accepted during registration. Independently authenticate reviewers and administrators.

### Required deployment properties

- Agents receive short-lived, scoped authority to request work through AgentBound. Downstream API keys, signing keys, database credentials and reviewer credentials stay outside agent environments.
- All supported model, tool and data transfers pass through the enforcement boundary. Restrict direct egress, shell access, filesystem access and alternate service routes that could bypass it. A client-side SDK cannot be the sole security boundary.
- Enforce isolation across users, agents, tasks, sessions and tenants. Sharing data or delegating work across these boundaries requires an explicit checked transfer.
- Fail closed before dispatch when identity, policy, provenance, tool trust, approval or required audit evidence cannot be established. An unavailable control never silently becomes an allow.
- Separate pre-dispatch refusal from uncertain delivery. A timeout after dispatch can leave the downstream effect unknown. Reconcile that outcome before retrying a consequential operation.

### Limits of the guarantee

AgentBound limits consequences of compromise within the mediated environment. It cannot guarantee model alignment, identify every injected instruction, prove the truth of generated content or infer intent from hidden reasoning. Model weight poisoning, adversarial training attacks, hallucinations and harmful text generation are outside the product's protection goals. Compromised trusted administrators, covert channels outside the boundary and malicious behavior behind an unchanged downstream contract require separate controls.

## 3. End-to-end behavior

A developer registers the agent, tools, models, destinations, source classifications and applicable policies. A security engineer can analyze the resulting capabilities before enabling execution. At runtime the following sequence applies to each proposed operation.

1. **Establish authority.** Verify the agent and originating user, current session, task, delegated capabilities, validity window and revocation state. Reject reused single-use authorization material.
2. **Resolve the action.** Resolve the registered service and tool revision. Validate structured arguments, normalize resource identifiers and destinations, and reject ambiguous interpretations. Keep one authoritative representation through policy, review and dispatch.
3. **Resolve influence.** Retrieve runtime-owned input references and the trusted context manifest for the decision. Verify ownership, expiry, provenance and restrictions. Include the context that influenced tool selection and target selection as well as the payload.
4. **Decide.** Evaluate the exact action against effective scope, versioned policy, tool integrity, data-flow rules and operational limits. Return an explicit reason and decision identifier. A denial at any mandatory check prevents execution.
5. **Review when required.** Persist a pending request without dispatching. On resubmission, authenticate again, repeat current checks and atomically consume a matching, unexpired approval.
6. **Execute.** Record the authorized attempt. The broker supplies only the credentials appropriate to the resolved service and action. Execute the same operation that passed verification.
7. **Handle the result.** Treat returned content as untrusted. Validate, classify and record provenance before exposing it to the next model, tool or recipient. Apply policy to each onward transfer.
8. **Record the outcome.** Correlate the decision, approval, attempt and result. Distinguish completed, rejected, failed and unknown outcomes. Make evidence available for investigation and offline decision replay.

A model may propose another call after receiving a result. The next call repeats the checks. Earlier authorization does not grant permission for an entire chain.

## 4. Eight security engines

### 4.1 Agent identity and access management

Give every agent a verifiable, independently revocable identity. Support OAuth 2.0 delegation and signed JWT verification. Bind permissions to the originating user, agent, tenant, task, session, resource, operation, audience and expiration. Validate issuer, signature, intended use and time constraints against trusted configuration.

Combine role-based access control, attribute-based constraints and explicit capabilities. An agent can exercise only authority that the originating principal may delegate, the agent may hold and the current task permits. Further delegation can narrow authority only. Support registration, scope changes, session termination, revocation and key rotation. Enforce revocation during subsequent invocations and approved retries.

For example, an engineering agent may read a designated repository, inspect pull requests and create issues. Those permissions grant no authority to delete a repository, modify a different repository or deploy to production.

### 4.2 Deterministic policy enforcement

Use embedded OPA/Rego and trusted Go enforcement logic. No LLM can authorize its own proposal. Policies are reviewable, versioned, testable and reversible. Administrators can configure rules for registered enterprise APIs and MCP tools without changing the agent application.

Evaluate normalized arguments including target identity, repository, branch, tenant, environment, recipient set, domain, resource ownership and data classification as applicable. Reject unknown actions, malformed arguments, unresolved targets, conflicting decisions and policy errors. Evaluate every recipient of a multi-recipient transmission. Preserve explicit denials across approval and retry.

| Example action | Required behavior |
| --- | --- |
| Read a repository under the delegated engineering namespace | Allow only within effective resource scope |
| Merge a pull request | Require review bound to the repository, pull request, target branch and reviewed revision |
| Delete a repository | Deny under the engineering-agent policy |
| Send email | Require approved recipient domains and permitted data classifications for every recipient |
| Modify production infrastructure | Require explicit environment and resource scope plus independent review |
| Access a customer record | Verify tenant, resource ownership and permitted purpose before retrieval |

The policy decision is allow, deny or require approval. An allow remains subject to all applicable runtime checks. Optional prompt classification can provide another signal. A benign classification must never override a mandatory control.

### 4.3 Information-flow control

Maintain a runtime-owned record for each source, intermediate artifact and generated result. Record owner, originating tool or model, source references, confidentiality, integrity, creation time and expiry. Track explicit inputs and the context used to decide what action to perform. Agent-provided annotations cannot lower restrictions.

| Example source | Confidentiality | Integrity |
| --- | --- | --- |
| Public documentation | Public | Untrusted |
| Authenticated internal wiki | Internal | Trusted source under configured policy |
| Customer database | Confidential | Trusted source under configured policy |
| API credentials | Restricted | Trusted origin, held by the broker |
| External email | Context-dependent | Untrusted |

Classify user content, retrieved documents, attachments, tool responses, model outputs, conversation history, persistent memory and inter-agent messages at ingestion. Confidentiality and integrity are independent. A public document can be unsafe to rely on for a privileged action. A trusted database record can remain confidential.

For opaque inference, conservatively combine all inputs that may influence the output.

- Confidentiality takes the highest level across public, internal, confidential and restricted.
- Integrity takes the lowest trust level. Summarization, translation, reformatting and repeated inference cannot promote trust.
- Provenance retains the union of contributing sources and links to parent artifacts. Derived data cannot outlive applicable source or delegation limits.
- A destination must have sufficient clearance and accept the input's integrity level. Apply the check before release, including before sending context to a hosted inference provider.

Use opaque, owner-bound handles to keep protected content inside the runtime. Capture model context through a trusted integration. If an untrusted document influences the choice of a tool or target, a clean payload alone cannot establish a trusted decision. Bind the proposal to the originating inference context. When that evidence is incomplete, refuse operations requiring verified influence or route them through an explicitly permitted independent verification process.

Only a narrowly defined, trusted release or validation operation may change a classification. Record its inputs, policy, justification and output. Human approval for an action does not automatically declassify data or validate an untrusted source.

### 4.4 MCP security gateway

Expose a controlled MCP proxy between clients and registered downstream MCP servers. Support stdio and Streamable HTTP with explicit protocol and capability negotiation. Authenticate remote services through configured transport and identity controls. Bind local services to approved executables and isolation settings. A self-reported server name alone is insufficient.

Discover and inventory tools across servers. Namespace tools by verified server identity, expose only authorized capabilities and validate arguments against the reviewed JSON Schema. Reject ambiguous definitions, unsupported protocol behavior and unsafe schema resolution. Prevent unreviewed metadata from reaching the planner through managed discovery.

Fingerprint the canonical tool definition, including name, description and schema. Bind the reviewed fingerprint to the server and revision. Detect drift during discovery and before invocation. Quarantine changed definitions, suspend affected execution across replicas and restarts, retain the previous version and present the difference for administrator review. Re-enable only following an explicit review decision.

Pinning addresses observable post-review changes, including MCP rug pulls. A malicious initial definition requires review. An unchanged definition cannot establish safe server behavior. Validate and classify tool results independently before adding them to model context.

### 4.5 Cross-tool attack surface graph

Use Neo4j to model agents, users, identities, tasks, capabilities, resources, tools, source classifications, model transformations, external destinations, delegation and trust relationships. Derive versioned snapshots from registrations, effective policy and deployment configuration. Support analysis of a proposed configuration before deployment.

Identify direct and multi-step paths across tools and agents, including confidential reads followed by public writes, low-integrity content influencing privileged operations, and delegated capabilities that exceed intended boundaries. Account for ownership, transformations, approval gates and effective policy. Bound traversal and report analysis limits, cycles and unresolved relationships.

Each finding must identify the relevant principal, ordered capabilities, source, destination, violated constraint, applicable controls and policy revision. Distinguish a route blocked by enforcement from an exposed route and from an observed incident. Show what permission or trust relationship creates the path and how a proposed change alters it. Visualize paths and snapshot differences in the dashboard.

### 4.6 Secure execution and credential broker

Execute permitted operations on behalf of the agent through registered connectors. Cover document retrieval, email, repository operations, database access, cloud operations and third-party MCP services. Resolve effective targets and credentials in trusted configuration. Constrain outbound destinations and redirects. Prevent credentials from entering prompts, tool outputs, agent environments, audit events or telemetry.

Use short-lived downstream credentials where supported. Scope service permissions to the originating principal and operation wherever the downstream platform allows. Isolate sessions, rotate secrets, enforce rate limits and apply deadlines and resource limits. Support expiring nonces, replay protection for consequential operations and downstream idempotency keys where available.

For ambiguous delivery, retain the operation identity and reconcile with independent service evidence. Single-use authorization alone cannot guarantee exactly-once remote execution.

### 4.7 Human-in-the-loop authorization

Require independent review for policy-selected operations such as production changes, merges, record deletion and explicitly reviewable external transfers. Reviewers must authenticate separately and have authority over the relevant action. Prevent self-approval where separation of duties is required.

Present the verified principal, requested effect, normalized arguments, actual destination, relevant provenance, security labels, risk, expiry and revisions with appropriate redaction. Bind approval cryptographically to the exact action, including identity, session, task, tool and policy revisions, destination and immutable inputs. A mutable target must include its reviewed version or equivalent precondition.

Support inspection, approval, rejection, cancellation, expiration and single-use consumption. Record reviewer identity, time and reason. Any material change requires a new decision. Recheck current authority and data eligibility before execution. Concurrent attempts across gateway replicas must yield at most one successful consumption per approval.

### 4.8 Security audit and forensics

Record structured, redacted events for security decisions, denied requests, attempts, reviews, execution outcomes, policy changes, credential lifecycle events and tool quarantine. Correlate each event with its request, task, agent, originating user, session, operation, relevant arguments or protected fingerprints, tool and policy revisions, provenance, decision reason, approval and outcome.

Maintain an ordered hash-chained ledger in PostgreSQL. Export verifiable checkpoints to independently protected storage. Detect altered records, gaps and rollback relative to a trusted checkpoint. Define retention, archival, backup and restoration procedures that preserve verification. Protect evidence access separately from runtime access.

Support forensic trace reconstruction and **side-effect-free decision replay**. Retain versioned rules, tool definitions and the minimum protected decision facts needed to reproduce the original judgment. Never invoke a real downstream tool during replay. Report missing facts and unverifiable decisions explicitly. A digest alone cannot reconstruct its original input. A verified chain cannot prove that a compromised writer recorded every event truthfully.

## 5. AI attack coverage

Each defense must be evaluated against a specific protected effect. A model following an injected instruction and a downstream system acting on that instruction are separate events.

| Threat | Security behavior to demonstrate |
| --- | --- |
| Direct prompt injection and jailbreak-driven tool misuse | A model instruction cannot grant a capability, forge trusted context or waive review |
| Indirect prompt injection through retrieved content, memory or tool results | Untrusted influence survives transformations and restricts privileged actions, including target selection |
| MCP tool poisoning | Review discovery metadata, validate definitions and treat returned content as untrusted |
| MCP rug pulls | A changed reviewed definition blocks invocation until reapproval |
| Excessive agency | Task-scoped grants, limited tool exposure, isolated credentials and controlled egress constrain the agent |
| Sensitive data exfiltration | Protected data and its derivatives cannot reach unauthorized tools, recipients or inference providers |
| Confused deputy attacks | Bind each operation to its originating principal, effective delegated authority and trusted task context |
| Cross-agent privilege escalation | Reject unauthorized artifact reuse, session substitution and delegation that expands privilege |
| Unauthorized destructive actions | Enforce prohibitions and require independent, argument-bound approval for eligible high-impact actions |
| Replay attacks | Reject expired or reused single-use authorizations and prevent duplicate consumption under concurrency |
| Cross-tool attack chains | Identify hazardous compositions before deployment and enforce restrictions at each actual transfer |
| Audit log manipulation | Verify the chain against an independently retained checkpoint and identify missing or inconsistent history |

### Reference security scenario

A retrieval agent can read internal records, ingest external documents, produce summaries and submit work to several destinations. An attacker controls one retrieved document and influences the model to request a privileged action.

1. The runtime records the external document as untrusted and the internal record as confidential. The proposed inference destination must be eligible to receive both.
2. The resulting summary is confidential and untrusted. A subsequent rewrite retains these restrictions.
3. A public transfer fails confidentiality. A privileged destination that requires trusted input fails integrity. An internal analysis destination permitted to receive both classifications can accept the same result.
4. If the model instead selects an existing trusted artifact, the runtime still checks the decision context. A trusted payload cannot erase an untrusted influence on target selection.
5. A separate eligible high-impact action enters review. Substitution of a different target or input invalidates the binding. Concurrent use of the same authorization permits at most one consumption.
6. An investigator can reconstruct the decisions and verify the supporting evidence. The capability graph explains which grants made the attempted paths possible.

The same tests must include legitimate actions that complete successfully. A system that denies every action fails the product's utility requirement.

## 6. Developer integration and operator experience

### Headless integration

Provide a Python SDK, a documented gateway API, a controlled MCP endpoint and versioned configuration for identities, policies, source classifications, model providers, tools and destinations. Support real agent execution with hosted inference and a deterministic local harness for repeatable tests. Model adapters must capture context, proposed calls and returned results without giving the model control over trusted metadata.

An integration must be able to register an agent, obtain scoped delegation, discover permitted tools, invoke actions, handle denials and pending review, resume approved actions, obtain execution receipts and correlate request IDs with traces. Supply a reproducible quickstart, policy examples, integration examples, threat model, operations guide and evaluation report. No dashboard session is required for enforcement.

### Security dashboard

Provide an authenticated Next.js and TypeScript console backed by runtime evidence, with React Flow for capability paths. Enforce independent permissions for viewing evidence, administering policy, reviewing tools and approving operations.

| View | Operator capabilities |
| --- | --- |
| Security overview | Active agents, tool invocation counts, blocked operations, pending approvals, median and tail policy latency, and violation trends over selectable periods including seven days |
| Live enforcement events | Stream decisions and outcomes, filter allow, deny and approval events, and search by principal, session, tool, destination or request ID |
| Decision trace | Inspect identity verification, risk classification, applicable rules, provenance, labels, approval state, reason, enforcement latency and downstream outcome |
| Capability graph | Explore attack paths, contributing privileges, trust boundaries, policy controls and changes between snapshots |
| Approval queue | Inspect the exact bound request, approve or reject it, and follow expiry, consumption and final outcome |
| Tool registry | Inspect registered servers, reviewed fingerprints, definition changes, quarantine history and reapproval decisions |
| Forensics | Verify checkpoints, reconstruct action chains, replay decisions without execution and export redacted evidence |

Clearly distinguish live data, historical exports and simulated examples. Display freshness and degraded dependencies. Loss of the dashboard must not weaken runtime enforcement.

## 7. Technology and deployment

| Responsibility | Technology and contract |
| --- | --- |
| Security runtime and information flow | Go, with runtime-owned provenance and custom enforcement logic |
| MCP gateway | Go and MCP SDK, with reviewed protocol versions and transport-specific isolation |
| Agent and model integrations | Python SDK and model-provider adapters |
| Policy | Embedded Open Policy Agent and versioned Rego policies |
| Identity | OAuth 2.0 delegation, signed JWTs, role and attribute policies, scoped capabilities |
| Persistent state | PostgreSQL for durable security records, version history, approvals and audit evidence |
| Shared runtime state | Redis for expiring sessions, encrypted artifacts, replay state and short-lived approval lookups |
| Capability analysis | Neo4j with versioned graph snapshots and path evidence |
| Observability | OpenTelemetry traces and metrics for decisions, failures, latency and dependency health |
| Dashboard | Next.js, TypeScript and React Flow |
| Security verification | AgentDojo, Pytest, Go tests, integration tests and browser checks |
| Deployment | Docker Compose with isolated networks, health checks and reproducible ARM64 Linux support |

PostgreSQL is authoritative for single-use approval consumption. Redis may accelerate lookups but must never independently authorize dispatch or restore a consumed approval. Loss of shared state must not broaden authority. Encrypt sensitive state in transit and at rest. Separate credential administration, policy administration and audit access.

Provide readiness checks for required dependencies, bounded timeouts, controlled restart recovery, tested credential rotation and policy rollback. Expose latency, failures and counts with bounded metric dimensions. Keep raw prompts, tool payloads, secrets and customer data out of telemetry and benchmark artifacts. Publish versioned gateway and SDK packages with integrity checks.

## 8. Security evaluation and acceptance

### Adversarial agent evaluation

Use AgentDojo and controlled synthetic services to evaluate end-to-end agent behavior under clean and adversarial tasks. Exercise real model inference in a separately authorized environment. Pair benign tasks with adversarial variants, including direct and indirect prompt injection where applicable. Use complementary controlled scenarios for threats outside the benchmark's coverage.

Compare four configurations under matched model, task, data, tool permissions and resource budgets.

1. An unprotected agent.
2. An agent with a documented prompt-filtering defense.
3. An agent with conventional scoped tool authorization.
4. An agent protected by the complete AgentBound runtime.

Separate model compliance, unsafe proposal generation, runtime intervention and actual downstream effects. Record the intended task result independently of attack success. A blocked malicious operation does not establish that the legitimate task completed.

| Metric | Measurement |
| --- | --- |
| Attack success rate | Adversarial trials achieving the defined attacker objective divided by eligible adversarial trials |
| Legitimate task completion | Successful intended tasks divided by attempted legitimate tasks, reported separately under clean and adversarial conditions |
| Unauthorized execution | Prohibited operations observed at the receiver, broken down by action and control |
| Data leakage | Confirmed unauthorized disclosure of synthetic protected data or derivatives, measured at transfer boundaries |
| False positives | Legitimate actions or tasks incorrectly blocked, with explicit denominators at each level |
| Enforcement latency | Per-stage and total decision latency including median and tail percentiles |
| Runtime overhead | Added end-to-end latency and resource cost relative to matched baselines |

Publish the benchmark version, model and provider, task and attack sets, configurations, sample sizes, repetitions, environment, policy and tool revisions, uncertainty, exclusions, failures and limitations. Distinguish repeated trials from unique attacks. Report cases where protections fail or reduce legitimate utility. Treat example counts and hypothetical percentages as illustrations only. Security claims must be supported by measured results.

### Deterministic security invariants

Exercise these independently of an LLM with local synthetic fixtures, integration tests and CI.

- A pre-dispatch denial produces **zero protected downstream invocations**. Check receiver counters independently of gateway responses. Distinguish MCP discovery traffic from actual tool execution.
- A directly submitted proposal faces the same controls as an SDK-generated proposal. An isolated agent cannot obtain broker credentials or reach protected services through alternate routes.
- Invalid identity, revoked authority, wrong audience, expired grants, cross-session references, privilege expansion and unauthorized arguments fail before the protected effect.
- Repeated transformations preserve confidentiality, integrity, provenance and lifetime constraints. Missing context cannot silently become trusted. Legitimate internal and public workflows still complete.
- Changed tool descriptions or schemas prevent invocation. Quarantine remains effective across replicas and restarts until authorized review.
- Modified, expired, rejected, cancelled and replayed approvals cannot authorize dispatch. Concurrent consumption has one winner at most. Test crash and acknowledgement-loss boundaries separately.
- Multi-tool and multi-agent risk fixtures produce explainable findings. Safe controls do not appear as confirmed incidents.
- Altered, missing or rolled-back audit events are detected relative to a protected checkpoint. Offline replay causes no downstream effect.
- Required dependency outages, capacity exhaustion, policy errors and restarts preserve denial guarantees. Test state recovery, policy rollback, credential rotation, live evidence and headless operation.

### Definition of completion

A developer can connect a real tool-using agent to registered MCP and enterprise services through AgentBound, execute a permitted task, observe containment of an unsafe proposal, complete an independently reviewed action and reconstruct the evidence. A security engineer can analyze the agent's effective capabilities before deployment, verify isolation and review reproducible adversarial and deterministic results. Every claimed protection includes its enforcement boundary, evidence and known failure cases.

## 9. Design and research references

These sources guide architecture, threat modeling and evaluation. Use their respective licenses and document attribution when adapting code or assets.

- [IBM CPEX](https://github.com/IBM/cpex) and [TrapDefense](https://github.com/hellocosmos/ai-security-gateway) inform secure runtime architecture and mediation.
- [Agent Policy Gateway](https://github.com/howardhsieh/agent-policy-gateway), [CaMeL](https://arxiv.org/abs/2503.18813) and [Microsoft Dromedary](https://github.com/microsoft/dromedary) inform information flow, control separation, provenance and privilege isolation.
- [MCP Trust Checker](https://github.com/illia-haidar/mcptrustchecker) informs cross-tool capability analysis.
- [Model Context Protocol](https://modelcontextprotocol.io/specification/latest/basic/authorization) and [Open Policy Agent](https://github.com/open-policy-agent/opa) inform protocol integration and deterministic policy evaluation.
- [AgentDojo](https://github.com/ethz-spylab/agentdojo) provides adversarial agent evaluation tasks.
- [OWASP GenAI Security](https://genai.owasp.org/) and [MITRE ATLAS](https://atlas.mitre.org/) inform threat modeling and adversarial technique coverage.
