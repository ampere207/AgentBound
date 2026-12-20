import { strict as assert } from "node:assert";
import { test } from "node:test";
import { compareSnapshots, graphPaths, parseEvidence } from "./evidence.ts";

const graph = {
  snapshot: "0".repeat(32), agent: "test-agent", policy_revision: "fixture-v5", capabilities: 3,
  findings: [
    { path: ["source", "model", "sink"], tools: ["read", "model", "write"], controls: ["flow_confidentiality"], approval_required: false },
    { path: ["source", "sink"], tools: ["read", "write"], controls: ["flow_confidentiality"], approval_required: true },
  ],
};

test("graph import preserves direct and model-mediated paths", () => {
  const evidence = parseEvidence(JSON.stringify(graph));
  assert.equal(evidence.kind, "graph");
  if (evidence.kind !== "graph") return;
  const topology = graphPaths(evidence.graph);
  assert.equal(topology.nodes.length, 3);
  assert.equal(topology.edges.length, 3);
  assert.deepEqual(topology.paths, [["0/source", "1/model", "2/sink"], ["0/source", "2/sink"]]);
  assert.throws(() => parseEvidence(JSON.stringify({ ...graph, findings: [{ ...graph.findings[0], controls: ["invalid"] }] })), /invalid finding/);
});

test("audit and approval imports retain only display fields", () => {
  const event = {
    request_id: "1".repeat(32), at: "2026-12-18T10:00:00Z", stage: "outcome", operation: "flow_deliver",
    decision: "deny", reason: "flow_confidentiality", status: 403, authorization: "private",
  };
  const trace = [event, event].map((item) => JSON.stringify(item)).join("\n");
  const evidence = parseEvidence(trace);
  assert.equal(evidence.kind, "audit");
  assert.ok(!JSON.stringify(evidence).includes("private"));
  const review = parseEvidence(JSON.stringify({
    id: "2".repeat(32), state: "pending", expires_at: event.at,
    request: { proposal: { arguments: { resource: "sink/reviewed", inputs: ["private"] } } },
  }));
  assert.equal(review.kind, "approval");
  assert.ok(!JSON.stringify(review).includes("private"));
  assert.throws(() => parseEvidence("x".repeat(1_048_577)), /1 MB/);
});

test("multi-agent traces keep their intermediate steps", () => {
  const evidence = parseEvidence(JSON.stringify({ ...graph, truncated: true, findings: [{
    path: ["a/doc", "a/model", "b/model", "b/sink"], tools: ["read","model","model","deliver"],
    controls: ["flow_integrity"], handoff: true, approval_required: true
  }] }));
  if (evidence.kind !== "graph") assert.fail();
  assert.equal(evidence.graph.truncated, true);
  assert.equal(evidence.graph.findings[0].handoff, true);
  assert.deepEqual(graphPaths(evidence.graph).paths[0], ["0/a/doc","1/a/model","2/b/model","3/b/sink"]);
});

test("snapshot comparison separates permitted egress from blocked paths", () => {
  const first = parseEvidence(JSON.stringify(graph));
  const next = parseEvidence(JSON.stringify({...graph, findings: [
    {...graph.findings[1], status:"exposed", controls:["permitted_egress"], approval_required:false}
  ]}));
  if (first.kind !== "graph" || next.kind !== "graph") assert.fail();
  const diff = compareSnapshots(first.graph, next.graph);
  assert.equal(diff.comparison, "1 added · 2 removed");
  assert.equal(diff.findings[0].status, "exposed");
  assert.equal(diff.findings[1].change, "Removed");
});
