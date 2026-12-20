export const maximumFileBytes = 1_048_576;

export type Finding = {
  status?: "blocked" | "exposed";
  change?: "Added" | "Removed" | "Unchanged";
  principal?: string;
  path: string[];
  tools: string[];
  handoff?: boolean;
  controls: ("model_clearance" | "flow_confidentiality" | "flow_integrity" | "permitted_egress")[];
  approval_required: boolean;
};

export type Graph = {
  agent: string;
  snapshot: string;
  policy_revision: string;
  truncated?: boolean;
  incomplete?: boolean;
  comparison?: string;
  capabilities: number;
  findings: Finding[];
};

export type AuditEvent = {
  request_id: string;
  at: string;
  stage: "attempt" | "outcome" | "credential" | "dispatch" | "discovery";
  operation: string;
  decision: string;
  reason: string;
  resource?: string;
  policy_revision?: string;
  approval?: string;
  status?: number;
};

export type Approval = {
  id: string;
  state: "pending" | "approved" | "consumed" | "cancelled" | "rejected" | "expired";
  expires_at: string;
  resource?: string;
};

export type Imported =
  | { kind: "graph"; graph: Graph }
  | { kind: "audit"; audit: AuditEvent[] }
  | { kind: "approval"; approval: Approval };

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function label(value: unknown, max = 160): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max &&
    !/[\p{Cc}\p{Cf}]/u.test(value);
}

function identifier(value: unknown, size: number): value is string {
  return typeof value === "string" && value.length === size && /^[0-9a-f]+$/i.test(value);
}

function date(value: unknown): value is string {
  return label(value, 40) && Number.isFinite(Date.parse(value));
}

function parseFinding(value: unknown): Finding {
  if (!object(value) || !Array.isArray(value.path) || value.path.length < 2 ||
      value.path.length > 8 || !value.path.every((item) => label(item, 128)) ||
      !Array.isArray(value.tools) || value.tools.length !== value.path.length ||
      !value.tools.every((item) => label(item, 64)) || !Array.isArray(value.controls) ||
      value.controls.length < 1 || value.controls.length > 2 ||
      !value.controls.every((item) => item === "model_clearance" || item === "flow_confidentiality" || item === "flow_integrity" || item === "permitted_egress") ||
      typeof value.approval_required !== "boolean") {
    throw new Error("The graph contains an invalid finding.");
  }
  return { ...(value.status === "blocked" || value.status === "exposed" ? {status:value.status} : {}),
    ...(label(value.principal) ? {principal:value.principal} : {}), handoff: value.handoff === true, path: value.path, tools: value.tools, controls: value.controls, approval_required: value.approval_required };
}

function parseGraph(value: Record<string, unknown>): Graph {
  if (!label(value.agent, 64) || !identifier(value.snapshot, 32) ||
      !label(value.policy_revision, 128) || typeof value.capabilities !== "number" ||
      !Number.isSafeInteger(value.capabilities) || value.capabilities < 0 ||
      !Array.isArray(value.findings) || value.findings.length > 500) {
    throw new Error("The capability graph does not match the AgentBound export format.");
  }
  return {
    agent: value.agent, snapshot: value.snapshot, policy_revision: value.policy_revision,
    incomplete: Array.isArray(value.warnings) && value.warnings.length > 0,
    truncated: value.truncated === true, capabilities: value.capabilities, findings: value.findings.map(parseFinding),
  };
}

function parseAudit(value: unknown): AuditEvent {
  if (!object(value) || !identifier(value.request_id, 32) || !date(value.at) ||
      (value.stage !== "attempt" && value.stage !== "outcome" && value.stage !== "credential" && value.stage !== "dispatch" && value.stage !== "discovery") ||
      !label(value.operation, 64) || !label(value.decision, 64)) {
    throw new Error("The audit trace contains an invalid event.");
  }
  return {
    request_id: value.request_id, at: value.at, stage: value.stage, operation: value.operation,
    decision: value.decision, reason: label(value.reason) ? value.reason : "",
    resource: label(value.resource, 128) ? value.resource : undefined,
    policy_revision: label(value.policy_revision, 128) ? value.policy_revision : undefined,
    approval: identifier(value.approval, 64) ? value.approval : undefined,
    status: typeof value.status === "number" && Number.isInteger(value.status) &&
      value.status >= 100 && value.status < 600 ? value.status : undefined,
  };
}

function parseApproval(value: Record<string, unknown>): Approval {
  if (!identifier(value.id, 32) || !date(value.expires_at) ||
      (value.state !== "pending" && value.state !== "approved" && value.state !== "consumed" && value.state !== "rejected" && value.state !== "cancelled" && value.state !== "expired")) {
    throw new Error("The approval does not match the AgentBound review export format.");
  }
  const request = object(value.request) ? value.request : undefined;
  const proposal = object(request?.proposal) ? request.proposal : undefined;
  const args = object(proposal?.arguments) ? proposal.arguments : undefined;
  return {
    id: value.id, state: value.state, expires_at: value.expires_at,
    resource: label(args?.resource, 128) ? args.resource : undefined,
  };
}

export function parseEvidence(input: string): Imported {
  if (new TextEncoder().encode(input).length > maximumFileBytes) {
    throw new Error("Evidence files must be 1 MB or smaller.");
  }
  const text = input.trim();
  if (!text) throw new Error("The evidence file is empty.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    try {
      const rows = text.split(/\r?\n/).filter((line) => line.trim());
      if (rows.length > 1000) throw new Error();
      parsed = rows.map((line) => JSON.parse(line) as unknown);
    } catch {
      throw new Error("Choose a valid AgentBound JSON or JSONL export.");
    }
  }

  if (object(parsed) && "findings" in parsed) return { kind: "graph", graph: parseGraph(parsed) };
  if (object(parsed) && "expires_at" in parsed) return { kind: "approval", approval: parseApproval(parsed) };
  const rows = Array.isArray(parsed) ? parsed : [parsed];
  if (rows.length === 0 || rows.length > 1000) throw new Error("Import 1 to 1,000 audit events.");
  return { kind: "audit", audit: rows.map(parseAudit) };
}

export function findingTitle(finding: Finding): string {
  if (finding.status === "exposed") return "Permitted external route";
  if (finding.controls.includes("model_clearance")) return "Model clearance violation";
  return finding.controls.includes("flow_confidentiality") ? "Confidentiality violation" : "Integrity violation";
}

export function graphPaths(graph: Graph) {
  const nodes = new Map<string, { id: string; label: string; column: number }>();
  const edges = new Map<string, { id: string; source: string; target: string; findings: number[] }>();
  const end = Math.max(2, ...graph.findings.map(f => f.path.length - 1));
  const paths = graph.findings.map(({ path }, index) => {
    const ids = path.map((name, step) => {
      const column = step === path.length - 1 ? end : step;
      const id = `${column}/${name}`;
      nodes.set(id, { id, label: name, column });
      return id;
    });
    for (let i = 1; i < ids.length; i++) {
      const [source, target] = [ids[i - 1], ids[i]];
      const id = JSON.stringify([source, target]);
      const existing = edges.get(id);
      if (existing) existing.findings.push(index);
      else edges.set(id, { id, source, target, findings: [index] });
    }
    return ids;
  });
  return { end, nodes: Array.from(nodes.values()), edges: Array.from(edges.values()), paths };
}

export function compareSnapshots(before: Graph, after: Graph): Graph {
  if (before.truncated || after.truncated || before.incomplete || after.incomplete) return after;
  const key = (f: Finding) => JSON.stringify([f.principal, f.path, f.tools, f.controls, f.approval_required, f.status]);
  const old = new Set(before.findings.map(key));
  const current = new Set(after.findings.map(key));
  const added = after.findings.filter(f => !old.has(key(f)));
  const removed = before.findings.filter(f => !current.has(key(f)));
  return {...after, comparison: `${added.length} added · ${removed.length} removed`, findings: [
    ...added.map(f => ({...f, change: "Added" as const})),
    ...removed.map(f => ({...f, change: "Removed" as const})),
    ...after.findings.filter(f => old.has(key(f))).map(f => ({...f, change: "Unchanged" as const})),
  ]};
}
