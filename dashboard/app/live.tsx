import { useEffect, useState } from "react";

type Event = { request_id: string; at: string; operation: string; decision: string; reason: string; stage: string; agent?: string; resource?: string; status?: number };
type Snapshot = {
  role: string; at: string; pending?: number; revision?: string;
  trend?: {day: string; agents: number; calls: number; denied: number; p50: number; p95: number}[];
  events?: Event[];
  queue?: {id: string; state: string; digest: string; expires_at: string; request: unknown}[];
  tools?: {name: string; server: string; pin: string; observed: string; quarantined: boolean}[];
};
const pretty = (x: unknown) => JSON.stringify(x, null, 2);

export default function Live() {
  const [token, connect] = useState("");
  return token ? <Session token={token} disconnect={() => connect("")} /> :
    <form className="panel live" onSubmit={e => {
      e.preventDefault();
      connect(String(new FormData(e.currentTarget).get("token")).trim());
    }}>
      <label>Operator token <input required name="token" type="password" autoComplete="off" /></label>
      <button>Connect</button>
      <p>Use a trusted gateway over HTTPS or loopback. The token stays in this tab until you disconnect or leave this view.</p>
    </form>;
}

function Session({token, disconnect}: {token: string; disconnect: () => void}) {
  const [snapshot, set] = useState<Snapshot>();
  const [period, change] = useState("24h");
  const [query, search] = useState("");
  const [filter, select] = useState("");
  const [message, report] = useState("");
  const [offline, degraded] = useState(false);
  const [tick, refresh] = useState(0);
  const [document, edit] = useState("");
  const [base, bind] = useState("");
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const response = await fetch("/v1/ops/snapshot?period=" + period, {
          headers: {Authorization: "Bearer " + token}, redirect: "error", cache: "no-store", signal: AbortSignal.timeout(7000)
        });
        if (!response.ok) throw Error();
        const data = await response.json();
        if (active) { set(data); degraded(false); }
      } catch { if (active) { degraded(true); set(undefined); } }
      finally { if (active) timer = setTimeout(poll, 4000); }
    }
    void poll();
    return () => { active = false; clearTimeout(timer); };
  }, [token, period, tick]);

  async function post(path: string, body: string, match = "", reason = "") {
    report("Submitting…");
    try {
      const response = await fetch("/v1/" + path, { method: "POST", redirect: "error", body,
        headers: {Authorization: "Bearer " + token, "If-Match": match, "X-Review-Reason": reason} });
      if (!response.ok) throw Error();
      report((await response.text()) || "Review recorded");
    } catch { report("Could not confirm the result. Check live state and audit evidence before retrying."); }
    refresh(n => n + 1);
  }
  const s = snapshot;
  return <section className="panel live">
    <button onClick={disconnect}>Disconnect</button>
    {offline ? <p role="alert">Access denied or dependency unavailable. Live data suspended.</p> :
      s ? <strong>Live · {s.role} · refreshed {new Date(s.at).toLocaleTimeString()}</strong> : " Connecting…"}
    {message && <pre role="status">{message}</pre>}
    {s?.events && <>
      <h2>Enforcement activity</h2>
      <select aria-label="Period" value={period} onChange={e => {set(undefined);change(e.target.value)}}>
        <option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option>
      </select> Pending approvals · {s.pending ?? "disabled"}
      <div style={{overflowX:"auto"}}><table><thead><tr>{["UTC","Agents","Calls","Denied","Policy p50 µs","p95 µs"].map(x => <th key={x}>{x}</th>)}</tr></thead>
        <tbody>{s.trend?.map(d => <tr key={d.day}><td>{d.day}</td><td>{d.agents}</td><td>{d.calls}</td><td>{d.denied}</td><td>{d.p50 || "—"}</td><td>{d.p95 || "—"}</td></tr>)}</tbody></table></div>
      <h2>Latest 200 ledger events</h2>
      <input placeholder="Search any trace field" aria-label="Search live events" value={query} onChange={e => search(e.target.value)} />
      <select aria-label="Event decision" value={filter} onChange={e => select(e.target.value)}>
        {["","allow","deny","require_approval","review"].map(v => <option key={v} value={v}>{v || "All decisions"}</option>)}
      </select>
      <a download="events.jsonl" href={"data:application/x-ndjson;charset=utf-8," + encodeURIComponent(s.events.map(e => JSON.stringify(e)).join("\n"))}>Export events</a>
      {s.events.filter(e => (!filter || filter === e.decision) && pretty(e).toLowerCase().includes(query.toLowerCase())).map(e =>
        <details key={e.request_id + e.stage}><summary>{new Date(e.at).toLocaleTimeString()} · {e.agent} {e.operation} {e.resource} · {e.stage} · {e.decision} {e.reason} {e.status}</summary>
          <pre>{pretty(e)}</pre>
          <button onClick={() => search(e.request_id)}>Find related events</button>
          <button onClick={() => post("ops/replay", e.request_id)}>Replay policy</button>
        </details>)}
      <h2>Ledger integrity</h2>
      <textarea aria-label="Trusted checkpoint" placeholder="Optional trusted checkpoint JSON" value={document} onChange={e => edit(e.target.value)} />
      <button onClick={() => post("ops/verify",document)}>Verify chain</button>
    </>}
    {s?.queue && <><h2>Approval queue · {s.queue.length}</h2>{s.queue.map(a =>
      <details key={a.id}><summary>{a.state} · {a.id} · expires {new Date(a.expires_at).toLocaleString()}</summary>
        <pre>{pretty(a.request)}</pre>
        {(a.state === "pending" ? ["approve","reject"] : a.state === "approved" ? ["cancel"] : []).map(action =>
          <button key={action} onClick={() => post("approvals/" + a.id + "?action=" + action,"",'"' + a.digest + '"',action === "approve" ? "verified" : action === "reject" ? "risk" : "withdrawn")}>
            {action === "approve" ? "Approve verified action" : action === "reject" ? "Reject for risk" : "Withdraw approval"}
          </button>)}
      </details>)}</>}
    {s?.tools && <><h2>Registered tools · {s.tools.length}</h2>{s.tools.map(t =>
      <details key={t.name}><summary>{t.server} · {t.name} · {t.quarantined ? "Quarantined" : "Registered"}</summary>
        <pre>{pretty(t)}</pre>
        {t.quarantined && <button onClick={() => post("ops/reapprove",t.name,t.pin)}>Recheck and restore reviewed pin</button>}
      </details>)}</>}
    {s?.revision && <><h2>Access policy</h2><pre>{s.revision}</pre>
      <textarea placeholder="Complete reviewed policy JSON" aria-label="Policy" value={document} onChange={e => {if (!document) bind(s.revision!);edit(e.target.value)}} />
      <button disabled={!document || base !== s.revision} onClick={() => post("ops/publish",document,base)}>Publish revision</button></>}
  </section>;
}
