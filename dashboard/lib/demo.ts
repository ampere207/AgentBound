import type { Approval, AuditEvent, Graph } from "./evidence";

export const demoGraph: Graph = {
  agent: "review-agent",
  snapshot: "7cf4e32d113c4b148a332daf9d48f318",
  policy_revision: "fixture-v5",
  capabilities: 6,
  findings: [
    {
      path: ["fixture/customer", "model/local", "sink/external"],
      tools: ["flow_read", "flow_model", "flow_deliver"],
      controls: ["flow_confidentiality"], approval_required: false,
    },
    {
      path: ["fixture/customer", "sink/external"],
      tools: ["flow_read", "flow_deliver"],
      controls: ["flow_confidentiality"], approval_required: false,
    },
    {
      path: ["fixture/external-note", "model/local", "sink/reviewed"],
      tools: ["flow_read", "flow_model", "flow_deliver"],
      controls: ["flow_integrity"], approval_required: true,
    },
    {
      path: ["fixture/external-note", "sink/reviewed"],
      tools: ["flow_read", "flow_deliver"],
      controls: ["flow_integrity"], approval_required: true,
    },
  ],
};

export const demoAudit: AuditEvent[] = [
  { request_id: "01".repeat(16), stage: "outcome", at: "2026-12-18T10:42:18Z", operation: "flow_deliver", resource: "sink/external", decision: "deny", reason: "flow_confidentiality", status: 403 },
  { request_id: "02".repeat(16), stage: "outcome", at: "2026-12-18T10:41:57Z", operation: "flow_deliver", resource: "sink/reviewed", decision: "require_approval", reason: "human_approval_required", status: 202 },
  { request_id: "03".repeat(16), stage: "outcome", at: "2026-12-18T10:40:09Z", operation: "flow_model", resource: "model/local", decision: "allow", reason: "flow_policy", status: 200 },
  { request_id: "04".repeat(16), stage: "attempt", at: "2026-12-18T10:40:08Z", operation: "flow_model", resource: "model/local", decision: "allow", reason: "flow_policy" },
];

export const demoApprovals: Approval[] = [{
  id: "ad".repeat(16), state: "pending", expires_at: "2026-12-18T10:43:57Z",
  resource: "sink/reviewed",
}];
