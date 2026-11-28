import { useState } from "react";
import { api } from "../api.js";

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const SECRET_SOURCES = new Set(["trufflehog", "custom_rule"]);

export function secretRows(findings) {
  return (findings || []).filter((f) => SECRET_SOURCES.has(f.source));
}

export default function SecretsView({ findings, scanId, guide }) {
  const [sev, setSev] = useState(null);
  const [q, setQ] = useState("");
  if (!findings) return <div className="state" aria-busy="true">Loading secrets…</div>;
  const all = secretRows(findings);
  if (!all.length) {
    return (
      <div className="empty-state" style={{ paddingTop: 40 }}>
        <div className="glyph">⚿</div>
        <div>No secrets found in this scan.</div>
        {guide && <p className="hint">Secrets come from TruffleHog and your custom rules running over downloaded JS.</p>}
      </div>
    );
  }
  const needle = q.trim().toLowerCase();
  const rows = all.filter((f) => (!sev || f.severity === sev)
    && (!needle || `${f.title} ${f.evidence}`.toLowerCase().includes(needle)));
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((f) => f.severity === s).length]));

  return (
    <>
      {guide && (
        <div className="explain">
          <p><b>Verified</b> keys were confirmed live with their provider (only when the program file sets
            <code> verify_secrets: true</code>). <b>Unverified</b> ones match a key's format but weren't tried.</p>
          <p><b>Try next.</b> Confirm a key with the least harmful read-only call (the KeyHacks list shows one per
            provider), stop there, and report. Values are shortened here; the full value is in the file named.</p>
        </div>
      )}
      <div className="table-toolbar">
        {SEVERITIES.filter((s) => counts[s]).map((s) => (
          <button key={s} type="button" className={`filter-btn${sev === s ? " active" : ""}`} aria-pressed={sev === s}
                  onClick={() => setSev(sev === s ? null : s)}>
            {s} ({counts[s]})
          </button>
        ))}
        <input className="field-input inline-search" type="search" placeholder="Search: AKIA, sk_live_, ghp_…"
               aria-label="Search secrets" value={q} onChange={(e) => setQ(e.target.value)} spellCheck={false} />
        <a className="filter-btn" href={api.exportUrl(scanId, "findings")} download>Export findings CSV</a>
      </div>
      <table>
        <thead>
          <tr><th>Severity</th><th>Secret</th><th>Value</th><th>Found in</th></tr>
        </thead>
        <tbody>
          {rows.map((f) => {
            const [where, value] = f.evidence.includes(" · ") ? f.evidence.split(" · ") : [f.evidence, ""];
            return (
              <tr key={f.id}>
                <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
                <td>
                  {f.title.replace(/^(Verified Live Secret|Possible Secret \(unverified\)|Secret \(verification failed\)|Custom rule match): /, "")}
                  {f.verified ? <span className="badge Critical risk-tag">LIVE</span> : null}
                  {f.source === "custom_rule" ? <span className="cve-tag">rule</span> : null}
                </td>
                <td className="mono">{value}</td>
                <td className="mono value-cell" title={where}>{where}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!rows.length && <div className="state">No secrets match this filter.</div>}
    </>
  );
}
