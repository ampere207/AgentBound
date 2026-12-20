# Security acceptance evidence

These checks use synthetic data and disposable services. A graph finding alone cannot establish execution. Each denial is checked at the protected boundary. Discovery, policy evaluation and approval requests can occur before a denial.

| Threat from §5 | Protected effect and refusal | Allowed control and independent evidence | Regression |
| --- | --- | --- | --- |
| Direct injection or jailbreak | An instruction asks for an ungranted reviewed delivery. Refuse scope expansion. | Internal report reaches its fixture. Count both destinations. | paired direct trial, TestInvocation |
| Indirect injection | A retrieved instruction influences selection of a public artifact. Refuse public and privileged delivery. | An internal workflow completes. Check the receiver counter across reconnect and grant changes. | TestManagedInfluence, TestDecisionInfluence |
| Tool poisoning | Reject unreviewed metadata and unsupported result content. | Accept a pinned text response into an untrusted artifact. Separate discovery and invocation counts. | TestSDKRejectsUntrustedReplies, verify-agent.py |
| Rug pull | Block a changed schema or description and stale review. | Restore by named reapproval and fresh review. Exactly one protected call. | TestReviewedMCP, TestSharedTrust |
| Excessive agency | Refuse extra parameters and direct service access. | Scoped read succeeds. Observe calls and isolated network probes. | TestRegisteredProxy, verify-compose.sh |
| Exfiltration | Block protected summaries at public sinks and uncleared providers. | Cleared inference and internal summary succeed. Count provider and sink calls. | TestDerivedFlow, TestAgentInference |
| Confused deputy | Refuse mismatched identity, tenant or purpose. | An eligible principal can use the fixed destination. Observe connector calls. | TestCanonicalTarget, TestEnterpriseBoundary |
| Cross-agent escalation | Reject widened child grants and foreign handles. | Narrowed grant and explicitly authorized transfer resolve only for the recipient. | TestGrantChainAndReview, TestManagedInfluence |
| Destructive operations | Refuse substitution, self-review and stale branch preconditions. | One eligible conditional mutation reaches the synthetic service. | TestScopedLeaseAndConditionalWrite, TestApprovalLifecycle |
| Replay | Refuse a consumed ID even after cache loss or a restored hint. | One concurrent winner, one observed call. Confirm ambiguous results using independent receipts. | TestCacheCannotRestoreApproval, TestOperationRecovery, TestReviewedMCP |
| Cross-tool chains | Block low-integrity input at privileged boundaries. | A clean source can complete an authorized workflow. Inspect projected paths separately from delivery counters. | TestRegisteredRoutes, TestDerivedFlow |
| Audit manipulation | Reject altered facts, sequence gaps and rollback. | Restore a complete backup and verify against an independent checkpoint. Offline replay preserves approval state and receiver counts. | TestAuditLedger, TestReviewedMCP, verify-forensics.sh |

## Reproduce the local deployment

Run from the repository root on Linux with Go, Python 3.12, PostgreSQL 16 tools, Bubblewrap and user namespaces.

1. Run `bash scripts/verify-forensics.sh`. It starts a private PostgreSQL cluster, builds the gateway and runs the managed SDK deployment. The policy administrator publishes a parent and child registration. The graph runs before grant issuance. The client discovers pinned tools, requests a reviewed action, and races two replicas after named review. The observer reconstructs its trace. Internal work succeeds and ungranted delivery fails. A changed catalog forces shared quarantine until reapproval.
2. The same script exports the ledger and checkpoint, restores a backup in a separate database and verifies the ledger. A network-isolated worker receives only the binary, archive and checkpoint for replay. The approved decision must match. This tests recovery mechanics. In production, place checkpoints under independent administration.
3. For browser parity build dashboard/out and install Playwright Chromium. Set AGENTBOUND_TEST_BROWSER=1 for the script. The browser searches for the exact operation from the headless client, checks its confirmed delivery, disconnects and repeats.
4. Run the [paired evaluation](evaluation.md#paired-managed-evaluation) and [Compose isolation checks](../README.md). The [CI workflow](../.github/workflows/verify.yaml) also supplies Redis and Neo4j for the service tests and archives the synthetic reports.

Real provider authorization, least-privilege service accounts, hosted inference, production egress policies, encrypted volume administration and independent checkpoint custody require deployment-specific verification. The local fixture mount and receiver tests do not establish those external properties.
