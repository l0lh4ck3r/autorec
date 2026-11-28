import { api } from "../api.js";
import { profileLabel } from "../format.js";
import { SEV_ORDER, sevKey } from "../severity.js";

const DISMISSED = ["false_positive", "duplicate"];

function duration(scan) {
  if (!scan.completed_at) return scan.status === "running" ? "running" : "—";
  const s = Math.round((new Date(scan.completed_at) - new Date(scan.started_at)) / 1000);
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}

function every(hours) {
  if (!hours) return "Off";
  return { 6: "Every 6 hours", 12: "Every 12 hours", 24: "Daily", 168: "Weekly" }[hours] || `Every ${hours} h`;
}

// What a hunter wants first from one scan: did it cover the target, how was it run, and what to look at.
export default function ScanOverview({ scan, findings, onTab }) {
  const opts = scan.options || {};
  const summary = scan.summary || {};
  const open = (findings || []).filter((f) => !DISMISSED.includes(f.triage));
  const counts = {};
  for (const f of open) counts[sevKey(f.severity)] = (counts[sevKey(f.severity)] || 0) + 1;
  const review = open.filter((f) => sevKey(f.severity) !== "Info").sort((a, b) => b.score - a.score).slice(0, 8);
  const context = [
    ["Scan type", profileLabel(scan.profile)],
    ["Started", new Date(scan.started_at).toLocaleString()],
    ["Duration", duration(scan)],
    ["Crawl depth", opts.depth || "default"],
    ["Max JS files", opts.max_files || "200"],
    ["File types", (opts.extensions || ["js", "mjs", "map", "json"]).map((e) => `.${e}`).join(" ")],
    ["WAF retry", opts.waf_retry ? "On" : "Off"],
    ["Keywords", (opts.keywords || []).join(", ") || "None"],
    ["Extra headers", opts.headers ? Object.keys(opts.headers).join(", ") : "None"],
    ["Re-scan", every(opts.monitor_hours)],
  ];

  return (
    <div className="scan-overview">
      <div className="so-top">
        <section className="panel so-coverage">
          <h2 className="panel-title">Coverage</h2>
          <div className="so-big"><b>{summary.urls ?? 0}</b> URLs collected</div>
          <dl className="so-stats">
            <div><dt>Assets</dt><dd>{summary.assets ?? 0}</dd></div>
            <div><dt>Technologies</dt><dd>{summary.technologies ?? 0}</dd></div>
            <div><dt>JS intel</dt><dd>{summary.intel ?? 0}</dd></div>
            <div><dt>Parameters</dt><dd>{summary.parameters ?? 0}</dd></div>
          </dl>
          <div className="so-actions">
            <button type="button" className="filter-btn" onClick={() => onTab("urls")}>View URLs</button>
            <a className="filter-btn" href={api.exportUrl(scan.id, "urls", "csv")} download>Export URLs</a>
            <a className="filter-btn" href={api.exportUrl(scan.id, "findings", "csv")} download>Export findings</a>
          </div>
        </section>
        <section className="panel so-context">
          <h2 className="panel-title">Scan settings</h2>
          <dl className="facts">
            {context.map(([k, v]) => <FactRow key={k} k={k} v={v} />)}
          </dl>
        </section>
      </div>

      <div className="so-sev" role="list" aria-label="Open findings by severity">
        {SEV_ORDER.slice(0, 4).map((s) => (
          <button key={s} type="button" role="listitem" className={`card sev-${s}`} onClick={() => onTab("findings")}>
            <span className="card-value">{counts[s] || 0}</span>
            <span className="card-label">{s}</span>
          </button>
        ))}
      </div>

      <section className="panel">
        <div className="so-head">
          <h2 className="panel-title">Needs review</h2>
          <button type="button" className="filter-btn" onClick={() => onTab("findings")}>All findings ({open.length})</button>
        </div>
        {!review.length ? (
          <div className="state">{open.length ? "Only Info findings: nothing to review." : "No open findings in this scan."}</div>
        ) : (
          <table className="stack-table">
            <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Source</th></tr></thead>
            <tbody>
              {review.map((f) => (
                <tr key={f.id}>
                  <td data-label="Severity"><span className={`badge ${sevKey(f.severity)}`}>{sevKey(f.severity)}</span></td>
                  <td data-label="Finding">{f.title}{f.source === "correlation" && f.validation !== "confirmed"
                    ? <span className="cve-tag">unconfirmed</span> : null}</td>
                  <td data-label="Evidence" className="evidence-cell" title={f.evidence}>{f.evidence}</td>
                  <td data-label="Source">{f.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function FactRow({ k, v }) {
  return (<><dt>{k}</dt><dd>{v}</dd></>);
}
