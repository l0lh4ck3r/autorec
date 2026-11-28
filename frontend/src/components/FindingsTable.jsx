import { useState } from "react";
import { api } from "../api.js";
import { SEV_ORDER, sevKey } from "../severity.js";
import { EmptyTab } from "./Tables.jsx";

const VERDICT = { confirmed: "Confirmed", not_reproduced: "Not reproduced", unverifiable: "Check manually" };

export function FindingsTable({ rows, onChanged }) {
  const [busy, setBusy] = useState(null);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [sev, setSev] = useState(null);  // null = everything except Info (when there is more than Info)
  const [showDismissed, setShowDismissed] = useState(false);
  if (!rows || !rows.length) return <EmptyTab label="findings" />;

  // Same title on the same host (http and https, say) is one row with a count;
  // a confirmed one represents the group so its report stays one click away.
  const groups = new Map();
  for (const r of rows) {
    const host = (r.evidence.match(/https?:\/\/([^/\s:]+)/) || [])[1] || r.evidence;
    const key = `${r.title}|${host}`;
    const g = groups.get(key);
    if (!g) groups.set(key, { ...r, all: [r] });
    else {
      g.all.push(r);
      if (r.validation === "confirmed" && g.validation !== "confirmed") groups.set(key, { ...r, all: g.all });
    }
  }
  const rank = (r) => (r.validation === "confirmed" ? 2 : 0) + (r.kev || r.verified ? 1 : 0);
  const all = [...groups.values()].sort((a, b) => rank(b) - rank(a) || b.score - a.score);
  const dismissed = (r) => r.all.every((x) => x.triage === "false_positive" || x.triage === "duplicate");
  const open = all.filter((r) => !dismissed(r));
  const dismissedCount = all.length - open.length;
  const counts = {};
  // count every open finding (not grouped rows); with the dismissed ones they add up to the tab's number
  for (const r of open) counts[sevKey(r.severity)] = (counts[sevKey(r.severity)] || 0) + r.all.length;
  const openTotal = open.reduce((n, r) => n + r.all.length, 0);
  const onlyInfo = open.every((r) => sevKey(r.severity) === "Info");
  // Info rows are mostly inventory ("MySQL detected"); hide them by default when real issues exist.
  const sorted = all.filter((r) => (showDismissed ? dismissed(r)
    : !dismissed(r) && (sev ? sevKey(r.severity) === sev : onlyInfo || sevKey(r.severity) !== "Info")));

  async function triage(group, status) {
    setError("");
    try {
      // a row can stand for several findings (same title and host): decide about all of them
      for (const finding of group.all) await api.triage(finding.id, status || null);
      await onChanged();
    } catch (e) {
      setError(e.message);
    }
  }

  async function validate(id) {
    setBusy(id);
    setError("");
    try {
      await api.validate(id);
      await onChanged();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  }
  async function draft(id) {
    setError("");
    try {
      setReport(await api.report(id));
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <>
      {error && <div className="form-error">{error}</div>}
      {report && (
        <div className="report-panel">
          <div className="table-toolbar">
            <span className="report-title">Report draft · finding #{report.finding_id}</span>
            <button type="button" className="filter-btn" onClick={() => navigator.clipboard?.writeText(report.markdown)}>
              Copy
            </button>
            <button type="button" className="filter-btn" onClick={() => setReport(null)}>Close</button>
          </div>
          <pre>{report.markdown}</pre>
        </div>
      )}
      <div className="table-toolbar">
        <button type="button" className={`filter-btn${!sev ? " active" : ""}`} aria-pressed={!sev} onClick={() => setSev(null)}>
          {onlyInfo ? `All (${openTotal})` : `Issues (${openTotal - (counts.Info || 0)})`}
        </button>
        {SEV_ORDER.filter((k) => counts[k]).map((k) => (
          <button key={k} type="button" className={`filter-btn${sev === k ? " active" : ""}`} aria-pressed={sev === k}
                  onClick={() => setSev(sev === k ? null : k)}>
            {k} ({counts[k]})
          </button>
        ))}
        {!sev && !onlyInfo && counts.Info > 0 && <span className="hint-inline">{counts.Info} info hidden</span>}
        {(dismissedCount > 0 || showDismissed) && (
          <button type="button" className={`filter-btn${showDismissed ? " active" : ""}`} aria-pressed={showDismissed}
                  onClick={() => setShowDismissed(!showDismissed)}>
            Dismissed ({dismissedCount})
          </button>
        )}
      </div>
      <table className="stack-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Evidence</th>
            <th>Source</th>
            <th><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={r.id}>
              <td data-label="Severity">
                <span className={`badge ${r.severity}`} title={`score ${r.score}`}>{r.severity}</span>
              </td>
              <td data-label="Title">
                {r.title}
                {r.all.length > 1 && <span className="cve-tag" title="Same finding on this host">×{r.all.length}</span>}
                {r.kev ? <span className="badge Critical risk-tag" title="CISA Known Exploited Vulnerability">KEV</span> : null}
                {r.epss != null ? (
                  <span className="badge Medium risk-tag" title="EPSS: probability of exploitation in the next 30 days">
                    EPSS {(r.epss * 100).toFixed(1)}%
                  </span>
                ) : null}
                {r.verified ? <span className="badge Critical risk-tag" title="Confirmed live by TruffleHog">LIVE</span> : null}
                {r.cve ? <span className="cve-tag">{r.cve}</span> : null}
                {r.source === "correlation" && r.validation !== "confirmed" ? (
                  <span className="cve-tag" title="Matched a word in the URL. Nothing has checked it: use Validate">
                    unconfirmed
                  </span>
                ) : null}
              </td>
              <td data-label="Evidence" className="evidence-cell" title={r.all.map((x) => x.evidence).join("\n")}>
                {r.evidence}
              </td>
              <td data-label="Source">{r.source}</td>
              <td className="actions">
                <select className="field-select compact" value={r.triage || ""} aria-label={`Triage: ${r.title}`}
                        onChange={(e) => triage(r, e.target.value)}>
                  <option value="">Open</option>
                  <option value="reported">Reported</option>
                  <option value="false_positive">False positive</option>
                  <option value="duplicate">Duplicate</option>
                </select>
                {r.validation && (
                  <span className={`verdict ${r.validation}`} title={r.validation_note || ""}>{VERDICT[r.validation]}</span>
                )}
                {r.validation === "confirmed" ? (
                  <button type="button" className="filter-btn" onClick={() => draft(r.id)}>Draft report</button>
                ) : sevKey(r.severity) !== "Info" ? (
                  <button type="button" className="filter-btn" disabled={busy === r.id} onClick={() => validate(r.id)}
                          title="Re-check this finding against the live target">
                    {busy === r.id ? "Checking…" : r.validation ? "Recheck" : "Validate"}
                  </button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
