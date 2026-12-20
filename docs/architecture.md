# Architecture

The Python SDK submits an action proposal to the Go gateway. The gateway authenticates the caller, resolves the tool and trusted provenance, validates and normalizes arguments, and evaluates the request against a pinned policy revision. Allowed requests proceed through the credential broker. Requests requiring approval wait for an independently authenticated reviewer. The gateway records the decision and downstream outcome.

| Component | Responsibility |
| --- | --- |
| Agent identity | Validate issuer, audience and expiry. Bind delegation to user, agent, session, resource and action |
| Policy engine | Evaluate normalized arguments and destinations with OPA/Rego. Return allow, deny or require approval with a reason and policy revision |
| Information flow | Apply runtime-owned confidentiality and integrity labels. Track source handles and conservatively propagate the highest confidentiality and lowest integrity across all inputs influencing a model output |
| MCP registry | Pin server identity and canonical tool definitions. Validate arguments and quarantine drift pending review |
| Approval service | Bind approval to a canonical digest covering identity, session, tool revision, arguments, destination and policy revision. Enforce expiry and atomically consume the approval before dispatch |
| Execution broker | Hold credentials in the trusted environment, scope them where supported and dispatch only to configured destinations |
| Audit | Store redacted decisions and execution outcomes in PostgreSQL. Hash-chain records and anchor checkpoints outside the primary database |
| Observability | Use OpenTelemetry for latency, failures and decision counts with bounded metric dimensions |

Use stable request identifiers to correlate decisions and outcomes. Revalidate policy and tool identity before approved execution. Treat ambiguous downstream delivery as an unknown outcome and reconcile it before retrying a side effect. Use downstream idempotency keys where supported.

The runtime uses PostgreSQL for the authoritative approval and audit state. Docker Compose separates the agent network from downstream tools. The gateway connects to both networks. Agent access to arbitrary networking, shell execution and downstream credentials must be constrained by deployment controls.

Tool fingerprints detect advertised definition changes. A server can change its behavior while retaining the same definition. Constrain downstream permissions and destinations independently.

The enterprise catalog extends flow_read and flow_deliver under agent-v10. Rego requires an exact signed scope and the configured operation direction. Managed access checks the principal and task against the current policy. Only registered reads can enter the inference loop. Writes pass through the same lineage checks and PostgreSQL consumption path as reviewed delivery. The gateway binds the operation kind, destination, recipient or reviewed head SHA and catalog fingerprint before dispatch. See [operations](operations.md) for exact response and credential requirements.

Managed requests reserve a session head before execution. Nested calls share the reservation and link their request IDs to the root. Each committed generation includes the previous request, protected action and inference fingerprints, source labels, lifetime and policy revision. New influence changes the approval binding. The gateway joins the session restrictions even when a client selects an older artifact. Explicit transfers require matching sender and recipient policy and preserve source restrictions unless an independently pinned release matches.

Every managed JWT or introspection result must match a live registration and complete ancestor chain. The gateway checks effective roles, immutable ownership, context, scope and temporal narrowing. Enterprise actions bind the registered tenant, owner and purpose. Every email recipient must match an explicitly approved domain. Conditional merges require a trusted transactional endpoint enforcing branch, base revision and head SHA atomically. The ordinary GitHub merge endpoint is deliberately refused because the configured contract requires all three checks.
