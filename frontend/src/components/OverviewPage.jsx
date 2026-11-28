import { useEffect, useState } from "react";
import { api } from "../api.js";
import { profileLabel, relTime, targetLabel } from "../format.js";
import { SEV_ORDER } from "../severity.js";

const PERIODS = [7, 30, 90];

// Horizontal bars, scaled to the largest value; numbers stay readable without a chart library.
function Bars({ items, onPick }) {
  const max = Math.max(1, ...items.map((i) => i.n));
  if (!items.some((i) => i.n)) return <div className="state">Nothing yet.</div>;
  return (
    <ul className="bars">
      {items.map((i) => (
        <li key={i.label}>
          <button type="button" className="bar-row" onClick={onPick ? () => onPick(i.label) : undefined} disabled={!onPick}>
            <span className="bar-label">{i.label}</span>
            <span className="bar-track"><span className={`bar-fill ${i.tone || ""}`} style={{ width: `${(i.n / max) * 100}%` }} /></span>
            <span className="bar-n">{i.n}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Card({ label, value, note, tone, onClick }) {
  return (
    <button type="button" className={`card ${tone || ""}`} onClick={onClick} disabled={!onClick}>
      <span className="card-label">{label}</span>
      <span className="card-value">{value}</span>
      {note && <span className="card-note">{note}</span>}
    </button>
  );
}

export default function OverviewPage({ guide, onFindings, onOpenScan, onNewScan }) {
  const [days, setDays] = useState(30);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let live = true;
    setError("");
    api.overview(days).then((d) => live && setData(d)).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [days, reload]);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">Overview</h1>
          {guide && <p className="hint">Open findings across every scan and target. A finding is resolved when a later
            completed scan of the same kind no longer reports it.</p>}
        </div>
        <div className="page-actions">
        <button type="button" className="btn-new" onClick={onNewScan}>+ New scan</button>
        <div className="seg" role="group" aria-label="Period">
          {PERIODS.map((d) => (
            <button key={d} type="button" className={days === d ? "active" : ""} aria-pressed={days === d}
                    onClick={() => setDays(d)}>{d} days</button>
          ))}
        </div>
        </div>
      </div>

      {error && (
        <div className="state error" role="alert">
          Couldn't load the overview: {error}{" "}
          <button type="button" className="filter-btn" onClick={() => setReload((n) => n + 1)}>Retry</button>
        </div>
      )}
      {!data && !error && <div className="state" aria-busy="true">Loading…</div>}
      {data && <Body data={data} days={days} onFindings={onFindings} onOpenScan={onOpenScan} />}
    </div>
  );
}

function Body({ data, days, onFindings, onOpenScan }) {
  const sev = SEV_ORDER.map((s) => ({ label: s, n: data.open_by_severity?.[s] ?? 0, tone: s }));
  return (
    <>
      <div className="cards">
        <Card label="Critical + high open" value={data.critical_high} tone={data.critical_high ? "crit" : ""}
              onClick={() => onFindings({ status: "open" })} />
        <Card label="Open findings" value={data.open} note={`${data.reported} reported`} onClick={() => onFindings({ status: "open" })} />
        <Card label={`New in ${days} days`} value={data.new_in_period} />
        <Card label={`Resolved in ${days} days`} value={data.resolved_in_period} tone="ok"
              onClick={() => onFindings({ status: "resolved" })} />
        <Card label={`Scans in ${days} days`} value={data.scans.total}
              note={data.scans.problems ? `${data.scans.problems} partial or failed` : data.scans.running ? `${data.scans.running} running` : ""}
              tone={data.scans.problems ? "warn" : ""} />
      </div>

      <div className="panels">
        <section className="panel">
          <h2 className="panel-title">Open by severity</h2>
          <Bars items={sev} onPick={(s) => onFindings({ status: "open", severity: s })} />
        </section>
        <section className="panel">
          <h2 className="panel-title">Open by category</h2>
          <Bars items={Object.entries(data.by_category || {}).map(([label, n]) => ({ label, n }))}
                onPick={(c) => onFindings({ status: "open", category: c })} />
        </section>
        <section className="panel">
          <h2 className="panel-title">How long they've been open</h2>
          <Bars items={Object.entries(data.age || {}).map(([label, n]) => ({ label, n, tone: label === "90d+" && n ? "Critical" : "" }))} />
        </section>
        <section className="panel">
          <h2 className="panel-title">New findings per day</h2>
          <Bars items={(data.new_per_day || []).slice(-14).map((d) => ({ label: d.day.slice(5), n: d.count }))} />
        </section>
      </div>

      <div className="panels two">
        <section className="panel">
          <h2 className="panel-title">Targets that need you</h2>
          {!data.targets?.length ? <div className="state">No open findings.</div> : (
            <table>
              <thead><tr><th>Target</th>{SEV_ORDER.slice(0, 4).map((s) => <th key={s} className="num">{s}</th>)}</tr></thead>
              <tbody>
                {data.targets.map((t) => (
                  <tr key={t.target}>
                    <td><button type="button" className="link-btn" onClick={() => onFindings({ status: "open", target: t.target })}>
                      {targetLabel(t.target)}</button></td>
                    {SEV_ORDER.slice(0, 4).map((s) => <td key={s} className="num">{t[s] || <span className="faint">0</span>}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
        <section className="panel">
          <h2 className="panel-title">Recent scans</h2>
          {!data.recent_scans?.length ? <div className="state">No scans yet.</div> : (
            <ul className="scan-list">
              {data.recent_scans.map((s) => (
                <li key={s.id}>
                  <button type="button" className="scan-row" onClick={() => onOpenScan(s.id)}>
                    <span className={`status-dot ${s.status}`} />
                    <span className="scan-row-target">{targetLabel(s.target)}</span>
                    <span className="faint">{profileLabel(s.profile)} · {s.status} · {relTime(s.started_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
