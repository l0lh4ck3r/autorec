import { useEffect, useRef } from "react";
import { profileLabel, relTime, targetLabel } from "../format.js";
import Launcher from "./Launcher.jsx";

const STATUSES = ["running", "queued", "completed", "partial", "failed", "stalled", "stopped"];
const SEVS = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];

function every(hours) {
  if (!hours) return "Off";
  return { 6: "6 h", 12: "12 h", 24: "Daily", 168: "Weekly" }[hours] || `${hours} h`;
}

// One row per target, newest scan first; a row opens that scan in the drawer.
export default function ScansPage({ profiles, guide, byTarget, filter, setFilter, launcherOpen, setLauncherOpen,
                                    onLaunched, selectedTarget, onOpen }) {
  const set = (key) => (e) => setFilter({ ...filter, [key]: e.target.value });
  const types = [...new Set(byTarget.map(([, list]) => list[0].profile))].sort();
  const q = filter.q.trim().toLowerCase();
  const rows = byTarget.filter(([t, list]) => (!q || t.includes(q))
    && (!filter.status || list[0].status === filter.status) && (!filter.type || list[0].profile === filter.type));

  return (
    <div className="page scans-page">
      <div className="page-head">
        <div>
          <h1 className="page-title">Scans</h1>
          {guide && <p className="hint">One row per target, showing its newest scan. Click a row for the results and
            earlier scans of that target.</p>}
        </div>
        {byTarget.length > 0 && (
          <button type="button" className={`btn-new${launcherOpen ? " active" : ""}`} aria-expanded={launcherOpen}
                  onClick={() => setLauncherOpen(!launcherOpen)}>
            {launcherOpen ? "Close" : "+ New scan"}
          </button>
        )}
      </div>

      {launcherOpen && (
        <section className="panel launch-panel" aria-label="New scan">
          <Launcher profiles={profiles} guide={guide} onLaunched={onLaunched} />
        </section>
      )}

      {byTarget.length === 0 ? <Welcome guide={guide} /> : (
        <>
          <div className="filterbar">
            <input className="field-input" type="search" placeholder="Search targets" aria-label="Search targets"
                   value={filter.q} onChange={set("q")} spellCheck={false} />
            <select className="field-select" value={filter.status} onChange={set("status")} aria-label="Status">
              <option value="">All statuses</option>
              {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <select className="field-select" value={filter.type} onChange={set("type")} aria-label="Scan type">
              <option value="">All scan types</option>
              {types.map((t) => <option key={t} value={t}>{profileLabel(t)}</option>)}
            </select>
          </div>
          {!rows.length ? <div className="state">No scans match these filters.</div> : (
            <table className="stack-table scans-table">
              <thead>
                <tr><th>Target</th><th>Type</th><th>Findings</th><th className="num">URLs</th><th>Re-scan</th>
                  <th>Last scanned</th><th>Status</th></tr>
              </thead>
              <tbody>
                {rows.map(([t, list]) => {
                  const s = list[0];
                  const f = s.findings || {};
                  return (
                    <tr key={t} className={`clickable${selectedTarget === t ? " selected" : ""}`} onClick={() => onOpen(s.id)}>
                      <td data-label="Target">
                        <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); onOpen(s.id); }}>
                          {targetLabel(t)}
                        </button>
                        {list.length > 1 && <span className="faint"> · {list.length} scans</span>}
                      </td>
                      <td data-label="Type">{profileLabel(s.profile)}</td>
                      <td data-label="Findings">
                        {SEVS.some(([k]) => f[k]) ? SEVS.filter(([k]) => f[k]).map(([k, l]) => (
                          <span key={k} className={`badge ${l} sev-count`} title={`${f[k]} ${k}`}>{f[k]}</span>
                        )) : <span className="faint">{f.info ? `${f.info} info` : "—"}</span>}
                      </td>
                      <td data-label="URLs" className="num">{s.urls ?? "—"}</td>
                      <td data-label="Re-scan">{every(s.options?.monitor_hours)}</td>
                      <td data-label="Last scanned" title={new Date(s.started_at).toLocaleString()}>{relTime(s.started_at)}</td>
                      <td data-label="Status"><span className={`topbar-status ${s.status}`}>{s.status}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}

// The open scan, over the table. Escape (outside a field) or the backdrop closes it.
export function ScanDrawer({ label, onClose, children }) {
  const closeRef = useRef(null);
  useEffect(() => {
    const before = document.activeElement;
    closeRef.current?.focus();
    const onKey = (e) => {
      if (e.key === "Escape" && !e.defaultPrevented && !["SELECT", "INPUT", "TEXTAREA"].includes(e.target.tagName)) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("keydown", onKey); before?.focus?.(); };
  }, []);  // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside className="scan-drawer" role="dialog" aria-modal="true" aria-label={label}>
        <button ref={closeRef} type="button" className="filter-btn drawer-close" onClick={onClose}>✕ Close</button>
        {children}
      </aside>
    </>
  );
}

function Welcome({ guide }) {
  return (
    <div className="empty-state welcome">
      <div className="glyph">◎</div>
      <div>No scans yet. Start one above.</div>
      {guide && (
        <ol className="welcome-steps">
          <li><b>Domain</b> + <b>quick</b>: a first look at a target (minutes).</li>
          <li><b>Domain</b> + <b>deep</b>: everything, including JavaScript analysis (longer).</li>
          <li><b>URL</b>: one page or JS file you found while browsing.</li>
          <li><b>Code</b>: a bundle or config you already have.</li>
        </ol>
      )}
      {guide && <p className="hint">Only scan targets you're authorized to test. Program rules go in <code>backend/programs/</code>.</p>}
    </div>
  );
}
