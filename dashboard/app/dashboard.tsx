"use client";

import { useId, useMemo, useRef, useState } from "react";
import {
  Background, BackgroundVariant, Controls, Handle, MarkerType, Position, ReactFlow,
} from "@xyflow/react";
import type { Edge, Node, NodeProps } from "@xyflow/react";
import Live from "./live";
import { demoApprovals, demoAudit, demoGraph } from "../lib/demo";
import {
  compareSnapshots, findingTitle, graphPaths, maximumFileBytes, parseEvidence,
} from "../lib/evidence";
import type { Approval, AuditEvent, Finding, Graph } from "../lib/evidence";

const views = [
  { name: "Overview", icon: "⊞" },
  { name: "Risk paths", icon: "⌘" },
  { name: "Audit trail", icon: "≡" },
  { name: "Approvals", icon: "✓" },
  { name: "Live operations", icon: "◉" },
] as const;
type View = typeof views[number]["name"];
type FlowNode = Node<{ label: string; column: number; active: boolean }, "capability">;
const role = ["Source", "Model", "Destination"];

function Capability({ data }: NodeProps<FlowNode>) {
  return (
    <div className={`capability capability-${data.column} ${data.active ? "capability-active" : ""}`}>
      {data.column > 0 && <Handle type="target" position={Position.Left} />}
      <span className="node-icon" aria-hidden="true">{["◈", "⟡", "↗"][data.column]}</span>
      <div><small>{role[data.column]}</small><strong>{data.label}</strong></div>
      {data.column < 2 && <Handle type="source" position={Position.Right} />}
    </div>
  );
}
const nodeTypes = { capability: Capability };

function RouteGraph({ graph, selected }: { graph: Graph; selected: number }) {
  const topology = useMemo(() => graphPaths(graph), [graph]);
  const nodes = useMemo(() => {
    const counts = Array(topology.end + 1).fill(0);
    const totals = Array(topology.end + 1).fill(0);
    for (const node of topology.nodes) totals[node.column]++;
    return topology.nodes.map(({ id, label, column }): FlowNode => ({
      id, type: "capability", position: {
        x: column * 270, y: counts[column]++ * 120 - (totals[column] - 1) * 60,
      },
      data: { label, column: column === 0 ? 0 : column === topology.end ? 2 : 1, active: topology.paths[selected]?.includes(id) ?? false },
      draggable: false,
    }));
  }, [topology, selected]);
  const edges = useMemo(() => topology.edges.map(({ id, source, target, findings }): Edge => {
    const active = findings.includes(selected);
    const color = active ? "#5ee9c0" : "#465c76";
    return {
      id, source, target, type: "default",
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
      style: { stroke: color, strokeWidth: active ? 2 : 1.3, strokeDasharray: active ? undefined : "5 5" },
    };
  }).sort((a, b) => Number(a.style?.strokeWidth) - Number(b.style?.strokeWidth)), [topology, selected]);

  return <div className="graph-canvas" aria-label="Interactive capability path diagram">
    <ReactFlow key={graph.snapshot} nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView
      fitViewOptions={{ padding: "24px", maxZoom: 1.15 }} minZoom={0.18} maxZoom={2}
      nodesConnectable={false} nodesDraggable={false} elementsSelectable={false}
      zoomOnScroll={false} panOnDrag proOptions={{ hideAttribution: true }}>
      <Background color="#294057" gap={19} size={1} variant={BackgroundVariant.Dots} />
      <Controls showInteractive={false} orientation="horizontal" position="bottom-left" />
    </ReactFlow>
  </div>;
}

function Badge({ children, tone = "neutral" }: { children: React.ReactNode; tone?: string }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}

function Findings({ graph, selected, onSelect }: { graph: Graph | null; selected: number; onSelect: (index: number) => void }) {
  const finding: Finding | undefined = graph?.findings[selected];
  return (
    <div className="graph-grid">
      <section className="panel graph-panel" aria-label="Capability graph">
        <div className="panel-header">
          <div><h2>Capability graph</h2><p>{graph?.truncated || graph?.incomplete ? "Partial results · check analysis warnings" : graph?.comparison ?? "Projected routes · execution requires separate evidence"}</p></div>
          {graph && <Badge tone="cyan">{graph.agent}</Badge>}
        </div>
        {graph?.findings.length ? <RouteGraph graph={graph} selected={selected} /> :
          <Empty>{graph ? "No capability risks were reported." : "Import a capability graph to display its paths."}</Empty>}
        <div className="graph-legend"><span><i />Selected path</span><span><i />Other flagged path</span></div>
      </section>
      <section className="panel detail" aria-label="Path details">
        <div className="panel-header"><div><h2>Path details</h2><p>{graph?.findings.length ?? 0} flagged paths</p></div></div>
        {finding && graph ? <>
          <div className="detail-body">
            <div className="detail-top"><Badge tone="amber">{finding.change ?? (finding.status === "exposed" ? "Exposed" : finding.handoff && !finding.status ? "Proposed handoff" : "Blocked by policy")}</Badge><span className="mono">PATH {String(selected + 1).padStart(2, "0")}</span></div>
            <h3>{findingTitle(finding)}</h3>
            {finding.principal && <p>{finding.principal} · {finding.status}</p>}
            <ol className="path-steps">
              {finding.path.map((value, index) => <li key={index}>
                <span className="step-dot" /><div><small>{index === 0 ? "Source" : index === finding.path.length - 1 ? "Destination" : finding.tools[index] === "flow_transfer" ? "Handoff" : "Model"}</small><strong title={value}>{value}</strong></div>
              </li>)}
            </ol>
            <div className="control-list">{finding.controls.map((control) => <code key={control}>{control}</code>)}</div>
            {finding.approval_required && <p className="approval-note">This destination also requires reviewer approval.</p>}
          </div>
          <div className="path-pager">
            <button onClick={() => onSelect(selected - 1)} disabled={selected === 0} aria-label="Previous path">←</button>
            <span>{selected + 1} of {graph.findings.length}</span>
            <button onClick={() => onSelect(selected + 1)} disabled={selected === graph.findings.length - 1} aria-label="Next path">→</button>
          </div>
        </> : <Empty>No path selected.</Empty>}
      </section>
    </div>
  );
}

function timestamp(value: string) {
  return new Date(value).toISOString().slice(11, 19);
}

const decisionLabel: Record<string, string> = { allow: "Allowed", deny: "Denied", require_approval: "Needs review" };
const decisionTone: Record<string, string> = { allow: "green", deny: "red", require_approval: "amber" };

function Audit({ events, full, onOpen }: { events: AuditEvent[]; full: boolean; onOpen: () => void }) {
  const [filter, setFilter] = useState("");
  const [decision, setDecision] = useState("all");
  const searchId = useId();
  const decisionId = useId();
  const rows = events.filter((event) => !full || (
    (decision === "all" || event.decision === decision) &&
    [event.request_id, event.operation, event.resource, event.reason].join(" ").toLowerCase().includes(filter.trim().toLowerCase())
  ));
  return <section className="panel" aria-label="Audit trail">
    <div className="panel-header">
      <div><h2>{full ? "Audit trail" : "Recent activity"}</h2><p>{full ? "Authorization attempts and outcomes in imported traces" : "Latest recorded authorization outcomes"}</p></div>
      {!full && <button className="text-button" onClick={onOpen}>View audit trail <span aria-hidden="true">↗</span></button>}
    </div>
    {full && <div className="filters">
      <div><label htmlFor={searchId}>Search trace</label><input id={searchId} value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="Request ID, operation, or reason" /></div>
      <div><label htmlFor={decisionId}>Decision</label><select id={decisionId} value={decision} onChange={(event) => setDecision(event.target.value)}>
        <option value="all">All decisions</option><option value="allow">Allowed</option><option value="deny">Denied</option><option value="require_approval">Needs review</option>
      </select></div>
    </div>}
    {rows.length ? <div className="table-scroll"><table><thead><tr>
      <th>Time (UTC)</th><th>Operation</th><th>Decision</th><th>Reason</th>{full && <th>Request ID</th>}
    </tr></thead><tbody>{(full ? rows : rows.slice(0, 3)).map((event, index) => <tr key={`${event.request_id}-${index}`}>
      <td className="mono" title={event.at}>{timestamp(event.at)}</td>
      <td><strong>{event.operation}</strong>{event.resource && <span className="table-secondary">{event.resource}</span>}</td>
      <td><Badge tone={decisionTone[event.decision]}>{decisionLabel[event.decision] ?? event.decision}{full && event.stage !== "outcome" ? " · " + event.stage : ""}</Badge></td>
      <td className="mono">{event.reason || "—"}</td>
      {full && <td className="mono wrap">{event.request_id}</td>}
    </tr>)}</tbody></table></div> : <Empty>{events.length ? "No events match your filters." : "Import an audit trace to view events."}</Empty>}
  </section>;
}

function Approvals({ approvals }: { approvals: Approval[] }) {
  return <section className="panel" aria-label="Approval status">
    <div className="panel-header"><div><h2>Approval records</h2><p>Status captured when the reviewer exported each record</p></div></div>
    {approvals.length ? <div className="table-scroll"><table><thead><tr>
      <th>Approval ID</th><th>Destination</th><th>Status</th><th>Expires (UTC)</th>
    </tr></thead><tbody>{approvals.map((approval) => <tr key={approval.id}>
      <td className="mono wrap">{approval.id}</td><td>{approval.resource ?? "—"}</td>
      <td><Badge tone={approval.state === "pending" ? "amber" : approval.state === "approved" ? "green" : "neutral"}>{approval.state}</Badge></td>
      <td className="mono">{new Date(approval.expires_at).toISOString().replace("T", " ").slice(0, 19)}</td>
    </tr>)}</tbody></table></div> : <Empty>Import a reviewer’s approval record to inspect it here.</Empty>}
  </section>;
}

export default function Dashboard() {
  const [view, setView] = useState<View>("Overview");
  const [graph, setGraph] = useState<Graph | null>(demoGraph);
  const [audit, setAudit] = useState<AuditEvent[]>(demoAudit);
  const [approvals, setApprovals] = useState<Approval[]>(demoApprovals);
  const [demo, setDemo] = useState(true);
  const [selected, setSelected] = useState(0);
  const [message, setMessage] = useState<{ text: string; error: boolean } | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const importSequence = useRef(0);
  const outcomes = audit.filter((event) => event.stage === "outcome");
  const latest = [...outcomes].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  const pending = approvals.filter((approval) => approval.state === "pending").length;
  const counts = [
    { label: "Projected capabilities", value: graph?.capabilities ?? 0, detail: "In the loaded profile", icon: "⌘", tone: "cyan" },
    { label: "Flagged paths", value: graph?.findings.length ?? 0, detail: "Projected routes", icon: "◇", tone: "amber" },
    { label: "Audit outcomes", value: outcomes.length, detail: "In loaded traces", icon: "≡", tone: "green" },
    { label: "Pending approvals", value: pending, detail: "In loaded records", icon: "◷", tone: "violet" },
  ];

  async function load(file: File) {
    const sequence = ++importSequence.current;
    try {
      if (file.size > maximumFileBytes) throw new Error("Evidence files must be 1 MB or smaller.");
      const evidence = parseEvidence(await file.text());
      if (sequence !== importSequence.current) return;
      if (demo) {
        setGraph(null);
        setAudit([]);
        setApprovals([]);
        setDemo(false);
      }
      if (evidence.kind === "graph") {
        setGraph(!demo && graph ? compareSnapshots({...graph, findings: graph.findings.filter(f => f.change !== "Removed")}, evidence.graph) : evidence.graph);
        setSelected(0);
        setView("Risk paths");
      } else if (evidence.kind === "audit") {
        setAudit((old) => {
          const merged = new Map((demo ? [] : old).map((e) => [JSON.stringify(e), e]));
          for (const event of evidence.audit) merged.set(JSON.stringify(event), event);
          return Array.from(merged.values()).slice(-1000);
        });
        setView("Audit trail");
      } else {
        setApprovals((old) => [...(demo ? [] : old).filter((item) => item.id !== evidence.approval.id), evidence.approval].slice(-1000));
        setView("Approvals");
      }
      setMessage({ text: `Imported ${file.name}`, error: false });
    } catch (error) {
      if (sequence !== importSequence.current) return;
      setMessage({ text: error instanceof Error ? error.message : "Could not import evidence.", error: true });
    }
  }

  function reset() {
    importSequence.current++;
    setDemo(true); setGraph(demoGraph); setAudit(demoAudit); setApprovals(demoApprovals);
    setSelected(0); setView("Overview"); setMessage(null);
  }

  return (
    <div className="console">
      <aside className="sidebar">
        <a className="brand" href="./"><span className="brand-icon" aria-hidden="true"><b /></span><span>AgentBound<small>Security dashboard</small></span></a>
        <nav aria-label="Dashboard">
          <div className="nav-label">WORKSPACE</div>
          {views.map(({ name, icon }) => <button key={name} aria-current={view === name ? "page" : undefined}
            onClick={() => setView(name)}><span aria-hidden="true">{icon}</span>{name}{view === name && <i />}</button>)}
        </nav>
        <div className="sidebar-bottom"><span className="status-dot" /><div><strong>{view === "Live operations" ? "Gateway workspace" : "Local workspace"}</strong><small>{view === "Live operations" ? "Same-origin access" : "Imported files stay local"}</small></div></div>
      </aside>
      <main>
        <header className="topbar">
          <div className="breadcrumb"><span>Workspace</span><i>/</i><strong>{view}</strong></div>
          {view !== "Live operations" && <div className="toolbar">
            <Badge tone={demo ? "cyan" : "green"}><span className="status-dot" />{demo ? "Demo evidence" : "Imported evidence"}</Badge>
            {!demo && <button className="text-button" onClick={reset}>Use demo</button>}
            <input type="file" ref={input} accept=".json,.jsonl,.ndjson,application/json" aria-label="Evidence file" hidden onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (file) void load(file);
            }} />
            <button className="import-button" onClick={() => input.current?.click()}><span aria-hidden="true">↑</span> Import evidence</button>
          </div>
          }
        </header>
        <div className="workspace">
          <div className="heading">
            <div className="eyebrow"><span /> AGENT SECURITY</div>
            <h1>{view === "Overview" ? "Security overview" : view}</h1>
            <p>{{
              Overview: "Inspect capability risks, enforcement decisions, and approval evidence.",
              "Risk paths": "Explore direct and model-mediated paths flagged by AgentBound.",
              "Audit trail": "Inspect redacted security decisions and dispatch attempts.",
              Approvals: "Inspect saved reviewer records and their recorded state.",
              "Live operations": "Connect to this gateway using your operator credential.",
            }[view]}</p>
          </div>
          {message && <div className={`notice ${message.error ? "notice-error" : ""}`} role={message.error ? "alert" : "status"}>
            {message.text}<button onClick={() => setMessage(null)} aria-label="Dismiss import message">×</button>
          </div>}
          {view === "Overview" && <div className="metrics">{counts.map((metric) => <section className="metric" key={metric.label}>
            <div><span>{metric.label}</span><i className={`metric-icon ${metric.tone}`} aria-hidden="true">{metric.icon}</i></div>
            <strong>{metric.value}</strong><small>{metric.detail}</small>
          </section>)}</div>}
          {(view === "Overview" || view === "Risk paths") && <Findings graph={graph} selected={selected} onSelect={setSelected} />}
          {(view === "Overview" || view === "Audit trail") && <Audit key={view} events={view === "Overview" ? latest : audit} full={view === "Audit trail"} onOpen={() => setView("Audit trail")} />}
          {view === "Approvals" && <Approvals approvals={approvals} />}
          {view === "Live operations" && <Live />}
          <footer><span>AgentBound</span>{graph && <span>Policy {graph.policy_revision} · Snapshot {graph.snapshot.slice(0, 8)}</span>}</footer>
        </div>
      </main>
    </div>
  );
}
