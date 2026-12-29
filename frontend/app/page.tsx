"use client";

import { useEffect, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

function Login({ onLogin }: { onLogin: (token: string) => void }) {
  const [email, setEmail] = useState("analyst@froge.local");
  const [password, setPassword] = useState("demo-analyst");
  const [error, setError] = useState("");
  async function login() {
    setError("");
    const res = await fetch(`${API}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (!res.ok) { setError("Invalid credentials"); return; }
    const data = await res.json();
    localStorage.setItem("froge_token", data.access_token);
    onLogin(data.access_token);
  }
  return (
    <main className="login">
      <form className="card login-card" onSubmit={(e) => { e.preventDefault(); void login(); }}>
        <div className="brand"><div className="brandmark">F</div><span>FROGÉ Sentinel</span></div>
        <h2>Security Operations Sign In</h2>
        <p className="metric-sub">Synthetic development environment</p>
        <label>Email<input value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {error && <p className="error">{error}</p>}
        <button type="submit">Authenticate</button>
      </form>
    </main>
  );
}

type Record = {
  id?: string;
  title?: string;
  name?: string;
  severity?: string;
  status?: string;
  description?: string;
  source?: string;
  event_type?: string;
  confidence?: number;
  action?: string;
  available?: boolean;
  asset_type?: string;
  criticality?: string;
  authorized_for_response?: boolean;
};

export default function Home() {
  const [token, setToken] = useState("");
  const [alerts, setAlerts] = useState<Record[]>([]);
  const [assets, setAssets] = useState<Record[]>([]);
  const [incidents, setIncidents] = useState<Record[]>([]);
  const [proposals, setProposals] = useState<Record[]>([]);
  const [agents, setAgents] = useState<Record[]>([]);
  const [model, setModel] = useState<Record>({});

  useEffect(() => {
    const saved = localStorage.getItem("froge_token");
    if (saved) setToken(saved);
  }, []);

  useEffect(() => {
    if (!token) return;
    const headers = { Authorization: `Bearer ${token}` };
    Promise.all([
      fetch(`${API}/api/v1/alerts`, { headers }).then(r => r.json()),
      fetch(`${API}/api/v1/assets`, { headers }).then(r => r.json()),
      fetch(`${API}/api/v1/incidents`, { headers }).then(r => r.json()),
      fetch(`${API}/api/v1/approvals`, { headers }).then(r => r.json()),
      fetch(`${API}/api/v1/ai/agents`, { headers }).then(r => r.json()),
      fetch(`${API}/api/v1/ai/status`, { headers }).then(r => r.json()),
    ]).then(([a,b,c,d,e,m]) => {
      setAlerts(Array.isArray(a) ? a : []);
      setAssets(Array.isArray(b) ? b : []);
      setIncidents(Array.isArray(c) ? c : []);
      setProposals(Array.isArray(d) ? d : []);
      setAgents(Array.isArray(e) ? e : []);
      setModel(m || {});
    }).catch(() => undefined);
  }, [token]);

  if (!token) return <Login onLogin={setToken} />;

  const nav = [
    ["Command Center","/"], ["Live Events","/#events"], ["Threat Detection","/#detection"],
    ["AI Analyst","/#ai"], ["AI Agents","/#agents"], ["Network","/#network"],
    ["Endpoints","/#endpoints"], ["Identity","/#identity"], ["Applications","/#applications"],
    ["Cloud","/#cloud"], ["Fraud","/#fraud"], ["Incidents","/#incidents"],
    ["Approvals","/#approvals"], ["Response History","/#responses"], ["Assets","/#assets"],
    ["Vulnerabilities","/#vulnerabilities"], ["AI Models","/#models"], ["Integrations","/#integrations"],
    ["Compliance","/#compliance"], ["Audit Logs","/#audit"], ["Reports","/#reports"],
    ["Users","/#users"], ["Roles","/#roles"], ["Settings","/#settings"],
  ];
  const bars = [36,48,31,62,44,72,54,82,67,91,58,76,48,63,88,70,53,79,64,84];

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><div className="brandmark">F</div><span>FROGÉ Sentinel</span></div>
        <nav className="nav">
          <div className="nav-section">Operations</div>
          {nav.slice(0,12).map(([label,href]) => <a href={href} key={label}><span>◇</span>&nbsp;<span>{label}</span></a>)}
          <div className="nav-section">Management</div>
          {nav.slice(12).map(([label,href]) => <a href={href} key={label}><span>◇</span>&nbsp;<span>{label}</span></a>)}
        </nav>
      </aside>
      <main className="main">
        <div className="topbar"><h1>Security Command Center</h1><div className="statusbar"><span className="dot" /> Demo telemetry <span>·</span> Simulation mode</div></div>
        <div className="notice">Development environment: all assets, events and responses are synthetic. No real banking system or customer data is connected.</div>
        <div className="grid" style={{marginTop:14}}>
          <div className="card span-3"><div className="metric-label">Open alerts</div><div className="metric">{alerts.filter(a => a.status !== "resolved").length}</div><div className="metric-sub">deterministic engine</div></div>
          <div className="card span-3"><div className="metric-label">Active incidents</div><div className="metric">{incidents.filter(i => i.status !== "resolved").length}</div><div className="metric-sub">requires analyst review</div></div>
          <div className="card span-3"><div className="metric-label">Registered assets</div><div className="metric">{assets.length}</div><div className="metric-sub">organization scope</div></div>
          <div className="card span-3"><div className="metric-label">Pending approvals</div><div className="metric">{proposals.filter(p => p.status === "proposed").length}</div><div className="metric-sub">human authorization gate</div></div>

          <div className="card span-8" id="detection"><h3>Security event activity</h3><div className="chart">{bars.map((b,i)=><div className="bar" key={i} style={{height:`${b}%`}} />)}</div></div>
          <div className="card span-4" id="ai"><h3>AI Agent status</h3><p className="metric-sub">{model.available ? "Local model available" : "Local model unavailable"}</p><div className="list">{agents.slice(0,5).map(a=><div className="list-row" key={a.id}><span>{a.name}</span><span className="badge badge-low">ready</span></div>)}</div></div>

          <div className="card span-7" id="alerts"><h3>Recent alerts</h3><table className="table"><thead><tr><th>Alert</th><th>Severity</th><th>Confidence</th><th>Status</th></tr></thead><tbody>{alerts.slice(0,8).map(a=><tr key={a.id}><td>{a.title}</td><td><span className={`badge badge-${a.severity}`}>{a.severity}</span></td><td>{Math.round((a.confidence || 0)*100)}%</td><td>{a.status}</td></tr>)}</tbody></table>{alerts.length===0&&<p className="metric-sub">No verified alerts yet.</p>}</div>
          <div className="card span-5" id="approvals"><h3>Approval center</h3><div className="list">{proposals.slice(0,6).map(p=><div className="list-row" key={p.id}><div><strong>{p.action}</strong><div className="metric-sub">{p.status}</div></div><span className={`badge badge-${p.status === "approved" ? "low" : "medium"}`}>{p.status}</span></div>)}</div>{proposals.length===0&&<p className="metric-sub">No response proposals.</p>}</div>

          <div className="card span-12" id="assets"><h3>Authorized asset inventory</h3><table className="table"><thead><tr><th>Asset</th><th>Type</th><th>Criticality</th><th>Response authorization</th></tr></thead><tbody>{assets.map(a=><tr key={a.id}><td>{a.name}</td><td>{a.asset_type}</td><td>{a.criticality}</td><td><span className={`badge ${a.authorized_for_response?"badge-low":"badge-medium"}`}>{a.authorized_for_response?"authorized simulation":"not authorized"}</span></td></tr>)}</tbody></table></div>
        </div>
      </main>
    </div>
  );
}
