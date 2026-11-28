import { useEffect, useState } from "react";
import { api } from "../api.js";
import { profileLabel, relTime, targetLabel } from "../format.js";
import { SEV_ORDER } from "../severity.js";

const PERIODS = [7, 30, 90];

// Horizontal bars, scaled to the largest value; numbers stay readable without a chart library.
function Bars({ items, onPick }) {
  const max = Math.max(1, ...items.map((i) => i.n));
  if (!items.some((i) => i.n)) return <div className="state">Nothing yet</div>;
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

function Card({ label, value, note, key_, onClick }) {
  return (
    <button type="button" className={`card${key_ ? " key" : ""}`} onClick={onClick} disabled={!onClick}>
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
  const scans = data.scans || {};
  return (
    <>
      <div className="cards">
        <Card label="Critical and high, open" value={data.critical_high} key_={data.critical_high > 0}
              onClick={() => onFindings({ status: "open" })} />
        <Card label="Open findings" value={data.open} note={data.reported ? `${data.reported} reported` : "none reported yet"}
              onClick={() => onFindings({ status: "open" })} />
        <Card label="New" value={data.new_in_period} note={`in the last ${days} days`} />
        <Card label="Resolved" value={data.resolved_in_period} note={`in the last ${days} days`}
              onClick={() => onFindings({ status: "resolved" })} />
      </div>

      <div className="ov-lead">
        <section className="panel ov-chart">
          <div className="panel-head">
            <h2 className="panel-title">New findings per day</h2>
            <span className="meta">last {days} days</span>
          </div>
          <DayChart rows={data.new_per_day || []} days={days} />
        </section>
        <section className="panel">
          <h2 className="panel-title">Open by severity</h2>
          <Bars items={sev} onPick={(s) => onFindings({ status: "open", severity: s })} />
        </section>
      </div>

      <div className="ov-grid">
        <section className="panel">
          <h2 className="panel-title">Open findings by target</h2>
          {!data.targets?.length ? <div className="state">No open findings</div> : (
            <table className="ov-targets">
              <thead><tr><th>Target</th><th>Severity mix</th>{SEV_ORDER.slice(0, 4).map((s) => <th key={s} className="num">{s}</th>)}</tr></thead>
              <tbody>
                {data.targets.map((t) => {
                  const total = SEV_ORDER.slice(0, 4).reduce((n, s) => n + (t[s] || 0), 0) || 1;
                  return (
                    <tr key={t.target}>
                      <td><button type="button" className="link-btn mono" onClick={() => onFindings({ status: "open", target: t.target })}>
                        {targetLabel(t.target)}</button></td>
                      <td><span className="mix" aria-hidden="true">
                        {SEV_ORDER.slice(0, 4).map((s) => t[s] ? <span key={s} className={`mix-${s}`} style={{ width: `${(t[s] / total) * 100}%` }} /> : null)}
                      </span></td>
                      {SEV_ORDER.slice(0, 4).map((s) => <td key={s} className="num">{t[s] || <span className="faint">0</span>}</td>)}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2 className="panel-title">Recent scans</h2>
            <span className="meta">{scans.total ?? 0} in {days} days{scans.problems ? ` · ${scans.problems} partial or failed` : ""}</span>
          </div>
          {!data.recent_scans?.length ? <div className="state">No scans yet</div> : (
            <ul className="scan-list">
              {data.recent_scans.map((s) => (
                <li key={s.id}>
                  <button type="button" className="scan-row" onClick={() => onOpenScan(s.id)}>
                    <span className={`status-dot ${s.status}`} />
                    <span className="scan-row-target mono">{targetLabel(s.target)}</span>
                    <span className="meta">{profileLabel(s.profile)} · {s.status} · {relTime(s.started_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="panel">
          <h2 className="panel-title">Open by category</h2>
          <Bars items={Object.entries(data.by_category || {}).map(([label, n]) => ({ label, n }))}
                onPick={(c) => onFindings({ status: "open", category: c })} />
        </section>
        <section className="panel">
          <h2 className="panel-title">Age of open findings</h2>
          <Bars items={Object.entries(data.age || {}).map(([label, n]) => ({ label, n }))} />
        </section>
      </div>
    </>
  );
}

// One bar per day of the period, oldest on the left; today is the only amber bar.
function DayChart({ rows, days }) {
  const byDay = Object.fromEntries(rows.map((r) => [r.day, r.count]));
  const today = new Date();
  const list = Array.from({ length: days }, (_, i) => {
    const d = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - (days - 1 - i)));
    const key = d.toISOString().slice(0, 10);
    return { key, n: byDay[key] || 0 };
  });
  const max = Math.max(4, ...list.map((d) => d.n));
  const step = Math.ceil(max / 4);
  const top = step * 4;
  const short = (k) => new Date(`${k}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
  const total = list.reduce((n, d) => n + d.n, 0);
  return (
    <figure className="daychart" aria-label={`${total} new findings in the last ${days} days`}>
      <div className="daychart-plot">
        {[4, 3, 2, 1, 0].map((g) => (
          <span key={g} className="grid" style={{ bottom: `${(g / 4) * 100}%` }}><span className="meta">{g * step}</span></span>
        ))}
        <div className="bars-row">
          {list.map((d, i) => (
            <span key={d.key} className={`daybar${i === list.length - 1 ? " today" : ""}${d.n ? "" : " zero"}`}
                  style={{ height: `${(d.n / top) * 100}%` }} title={`${short(d.key)}: ${d.n} new`} />
          ))}
        </div>
      </div>
      <figcaption className="daychart-x meta">
        <span>{short(list[0].key)}</span><span>{short(list[Math.floor(list.length / 2)].key)}</span><span>Today</span>
      </figcaption>
    </figure>
  );
}
