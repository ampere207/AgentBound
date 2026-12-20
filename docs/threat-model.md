# Threat model

AgentBound assumes that the model, agent proposals, external documents and MCP tool responses may carry hostile instructions. It protects scoped credentials, confidential data, consequential tool actions and evidence of enforcement. The trusted boundary includes the gateway, policy administration, identity issuer, credential broker, trusted provenance collector and deployment isolation.

| Invariant | Verification |
| --- | --- |
| Every supported action is mediated | Verify that the agent cannot directly reach the synthetic downstream service or obtain its credentials |
| Authorization is explicit | Reject unmatched policy, invalid identity, missing provenance, unknown tools and malformed requests with zero downstream calls |
| Derived data inherits restrictions | Verify that summarization does not lower confidentiality and that untrusted input cannot authorize a privileged action |
| Approvals apply to one exact action | Reject changed arguments, stale revisions, cross-session reuse and concurrent replay |
| Tool changes require review | Suspend execution when a pinned tool definition changes |
| Security decisions are reconstructable | Record identity, request digest, tool and policy revisions, provenance references, decision and outcome without raw confidential payloads |

The guarantees apply to mediated actions in the configured environment. Sending model context to a hosted provider is itself a data transfer and requires an authorized destination. With opaque inference, provenance is conservative and may block legitimate actions. Declassification requires an explicit trusted policy path.

The initial scope excludes model weight poisoning, adversarial training, hallucinations, harmful text generation, compromised gateway administrators and covert channels outside mediated operations.

The configured chat provider receives public task instructions and only artifacts within its operator-assigned clearance. Treat the provider as an authorized data processor with untrusted outputs. The gateway owns the transient conversation, accepts one structured read per turn and denies unsupported calls. Never place protected data in the free-form task.

The registry file, quarantine directory and operator account are trusted. A local stdio command runs under the gateway OS identity with an empty environment. Use isolated servers for third-party code. Restrict the service account of each registered tool. Pinning checks advertised contracts, not the safety of a service or its output.

Inference selections inherit the entire submitted context even when the chosen text itself is trusted. Across independent requests the issuer must require the relevant decision context and withhold broader tokens. Unobserved external memory and alternate credentials remain outside this guarantee. Public fixture_read remains a separate demonstration.

Treat role bindings, policy files and the introspection endpoint as trusted administration. Tenant and task participate in artifact ownership, review binding and evidence. Managed mode requires explicit grants at both the issuer and role layer. Without an access policy, the local demonstration uses signed fixture scopes alone.

The graph models possible combinations of an operator-supplied profile and reviewed policy. It cannot attest live token issuance or hidden context. MCP argument constraints may eliminate some projected paths. Cross-agent links are explicit deployment hypotheses, never inferred permission to share artifacts.

## Operator and enterprise boundary

The console is optional. A trusted static build and the management origin handle separate bearer credentials for policy publication, review, tool administration and evidence. A stolen reviewer credential permits decisions within that role. The demo has one reviewer principal. The ledger records code-based reasons. Perform individual attribution and strong login at the management perimeter.

Enterprise aliases map to trusted, fixed HTTPS endpoints. A GET endpoint must be read-only and suitable for confidential classification. Remote content remains untrusted unless the operator pins an exact reviewed public document digest. Pinning is a release decision. Only approve bytes independently checked for public disclosure and integrity. Only provision dedicated downstream credentials on the gateway. Never mount those files into the agent or execute untrusted stdio plugins on the gateway host. A credential-bearing upstream is trusted to keep its own credentials private. The gateway rejects literal token echoes, but cannot contain arbitrary covert leakage from a compromised service.

Network tests verify the Compose agent network cannot resolve and connect to the configured protected service names. Operators must separately isolate host access, alternate routes, outbound traffic, Docker control sockets and cloud metadata. Provider behavior, downstream identity and authorization, audit retention and external checkpoint custody remain deployment responsibilities.

Managed influence accumulates conservatively within an issuer, tenant, user, agent, task and session. Reissuing a token does not reset the decision head. The issuer and context collector must prevent clients from starting a fresh attested session to conceal prior influence. Expired or incomplete chains fail closed. The isolated synthetic fixture profile has no such assurance.

Named operator credentials require independent provisioning with canonical principal names. A policy publisher can change grants and release rules and is a trusted administrator. Keep review authority and signing keys separate. Distinct accounts for one human require identity-provider enforcement. Never grant write privileges to an integration that cannot enforce the specified version preconditions.

## Historical evidence

Treat graph paths as modeled potential. Establish execution using the linked trace and independent receiver evidence. A ledger writer could omit or misstate facts before checkpointing. Independent checkpoint custody protects against later history changes. The protected archive includes security-sensitive configuration and approved arguments. Limit its readers, encrypt storage and keep checkpoints separate. Replay uses captured authority and rule inputs, so it cannot independently establish that a historical issuer or provider told the truth.
