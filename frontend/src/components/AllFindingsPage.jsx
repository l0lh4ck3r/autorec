import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { relTime, targetLabel } from "../format.js";
import { SEV_ORDER } from "../severity.js";

const STATUSES = [
  ["open", "Open"], ["resolved", "Resolved"], ["reported", "Reported"], ["dismissed", "Dismissed"], ["", "All"],
];
const STATUS_LABEL = { open: "Open", resolved: "Resolved", reported: "Reported", false_positive: "False positive", duplicate: "Duplicate" };
const CATEGORIES = ["Vulnerabilities", "Secrets", "Takeovers & exposure", "Outdated software", "URL leads", "Changes", "Other"];
const VERDICT = { confirmed: "Confirmed", not_reproduced: "Not reproduced", unverifiable: "Check manually" };

function csv(rows) {
  const cols = ["severity", "title", "target", "category", "status", "evidence", "first_seen", "last_seen", "source"];
  // a leading = + - @ makes spreadsheets run the cell as a formula
  const cell = (v) => `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
  // BOM: Excel reads the file as UTF-8
  return "\ufeff" + [cols.join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\r\n");
}

export default function AllFindingsPage({ initial, guide, onOpenScan }) {
  const [filters, setFilters] = useState({ status: "open", severity: "", category: "", target: "", q: "", ...initial });
  const [q, setQ] = useState(filters.q);
  const [target, setTarget] = useState(filters.target);
  const trigger = useRef(null);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(null);
  const [reload, setReload] = useState(0);

  useEffect(() => {  // typing: wait for a pause before asking the server
    const t = setTimeout(() => setFilters((f) => (f.q === q.trim() && f.target === target.trim() ? f
      : { ...f, q: q.trim(), target: target.trim() })), 250);
    return () => clearTimeout(t);
  }, [q, target]);
  useEffect(() => {
    let live = true;
    setError("");
    api.allFindings({ ...filters, limit: 2000 }).then((d) => {
      if (!live) return;
      setData(d);
      // a triaged row can leave the current filter: keep showing it until the user closes the drawer
      setOpen((cur) => (cur ? d.rows.find((r) => r.id === cur.id) || cur : null));
    }).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [filters, reload]);

  const set = (key) => (e) => setFilters({ ...filters, [key]: e.target.value });

  function download() {
    if (data.total > data.rows.length
        && !window.confirm(`Only the first ${data.rows.length} of ${data.total} findings will be exported. Narrow the filters to get the rest. Continue?`)) return;
    const url = URL.createObjectURL(new Blob([csv(data.rows)], { type: "text/csv;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "autorec-findings.csv" });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function show(row, e) {
    trigger.current = e?.currentTarget?.querySelector?.(".row-link") || e?.currentTarget || null;
    setOpen(row);
  }
  function close() {
    setOpen(null);
    trigger.current?.focus?.();
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">Findings</h1>
          {guide && <p className="hint">Every finding from every scan, once. Open means the newest completed scan of that
            kind still reports it. Click a row for details, validation and triage.</p>}
        </div>
        {data && data.rows.length > 0 && <button type="button" className="filter-btn" onClick={download}>Export CSV</button>}
      </div>

      <div className="filterbar">
        <input className="field-input" type="search" placeholder="Search title or evidence" aria-label="Search findings"
               value={q} onChange={(e) => setQ(e.target.value)} spellCheck={false} />
        <input className="field-input" type="search" placeholder="Target" aria-label="Filter by target"
               value={target} onChange={(e) => setTarget(e.target.value)} spellCheck={false} />
        <select className="field-select" value={filters.severity} onChange={set("severity")} aria-label="Severity">
          <option value="">All severities</option>
          {SEV_ORDER.map((s) => <option key={s}>{s}</option>)}
        </select>
        <select className="field-select" value={filters.category} onChange={set("category")} aria-label="Category">
          <option value="">All categories</option>
          {CATEGORIES.map((c) => <option key={c}>{c}</option>)}
        </select>
        <div className="seg" role="group" aria-label="Status">
          {STATUSES.map(([k, l]) => (
            <button key={k} type="button" className={filters.status === k ? "active" : ""} aria-pressed={filters.status === k}
                    onClick={() => setFilters({ ...filters, status: k })}>{l}</button>
          ))}
        </div>
      </div>

      {error && <div className="state error" role="alert">{error}</div>}
      {!data && !error && <div className="state" aria-busy="true">Loading…</div>}
      {data && !data.rows.length && <div className="state">No findings match these filters.</div>}
      {data && data.rows.length > 0 && (
        <>
          <p className="hint">{data.total} finding{data.total === 1 ? "" : "s"}{data.total > data.rows.length ? `, showing ${data.rows.length}` : ""}</p>
          <table className="stack-table findings-all">
            <thead>
              <tr><th>Severity</th><th>Title</th><th>Target</th><th>Category</th><th>Status</th><th>Last seen</th></tr>
            </thead>
            <tbody>
              {data.rows.map((r) => (
                <tr key={r.id} className={`clickable${open?.id === r.id ? " selected" : ""}`}
                    onClick={(e) => show(r, e)}>
                  <td data-label="Severity"><span className={`badge ${r.severity}`}>{r.severity}</span></td>
                  <td data-label="Title">
                    <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); trigger.current = e.currentTarget; setOpen(r); }}>{r.title}</button>
                    {r.source === "correlation" && r.validation !== "confirmed" && <span className="cve-tag">unconfirmed</span>}
                    {r.kev ? <span className="badge Critical risk-tag">KEV</span> : null}
                    {r.verified ? <span className="badge Critical risk-tag">LIVE</span> : null}
                    {r.validation && <span className={`verdict ${r.validation}`}>{VERDICT[r.validation]}</span>}
                  </td>
                  <td data-label="Target">{targetLabel(r.target)}</td>
                  <td data-label="Category">{r.category}</td>
                  <td data-label="Status"><span className={`status-pill ${r.status}`}>{STATUS_LABEL[r.status]}</span></td>
                  <td data-label="Last seen" title={new Date(r.last_seen).toLocaleString()}>{relTime(r.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {open && <FindingDrawer row={open} onClose={close} onChanged={() => setReload((n) => n + 1)}
                              onOpenScan={onOpenScan} />}
    </div>
  );
}

function FindingDrawer({ row, onClose, onChanged, onOpenScan }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState(null);
  const closeRef = useRef(null);

  useEffect(() => {
    setError("");
    setReport(null);
    closeRef.current?.focus();
    const onKey = (e) => {  // Escape inside a menu or field belongs to that control
      if (e.key === "Escape" && !e.defaultPrevented && !["SELECT", "INPUT", "TEXTAREA"].includes(e.target.tagName)) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [row.id]);  // eslint-disable-line react-hooks/exhaustive-deps

  async function act(fn) {
    setError("");
    setBusy(true);
    try {
      await fn();
      onChanged();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  const triage = ["reported", "false_positive", "duplicate"].includes(row.status) ? row.status : "";

  return (
    <aside className="drawer" role="dialog" aria-modal="false" aria-label={`Finding: ${row.title}`}>
      <div className="drawer-head">
        <span className={`badge ${row.severity}`}>{row.severity}</span>
        <h2 className="drawer-title">{row.title}</h2>
        <button ref={closeRef} type="button" className="filter-btn" onClick={onClose} aria-label="Close details">✕</button>
      </div>
      {error && <div className="form-error" role="alert">{error}</div>}
      <dl className="facts">
        <dt>Target</dt><dd>{targetLabel(row.target)}</dd>
        <dt>Status</dt><dd><span className={`status-pill ${row.status}`}>{STATUS_LABEL[row.status]}</span></dd>
        <dt>Category</dt><dd>{row.category} · {row.source}</dd>
        <dt>Score</dt><dd>{row.score}{row.cve ? ` · ${row.cve}` : ""}{row.epss != null ? ` · EPSS ${(row.epss * 100).toFixed(1)}%` : ""}</dd>
        <dt>First seen</dt><dd>{new Date(row.first_seen).toLocaleString()}</dd>
        <dt>Last seen</dt><dd>{new Date(row.last_seen).toLocaleString()}</dd>
        {row.validation && <><dt>Validation</dt><dd>{VERDICT[row.validation]}{row.validation_note ? ` · ${row.validation_note}` : ""}</dd></>}
      </dl>
      <h3 className="section-title">Evidence</h3>
      <pre className="evidence-block">{row.evidence}</pre>
      {row.source === "correlation" && row.validation !== "confirmed" && (
        <p className="hint warn">A word in a URL matched. Nothing has requested or checked it: validate before reporting.</p>
      )}
      <h3 className="section-title">Seen in {row.scans.length} scan{row.scans.length === 1 ? "" : "s"}</h3>
      <div className="chips">
        {row.scans.map((id) => (
          <button key={id} type="button" className="filter-btn" onClick={() => onOpenScan(id)}>#{id}</button>
        ))}
      </div>
      <div className="drawer-actions">
        <select className="field-select compact" value={triage} aria-label="Triage" disabled={busy}
                onChange={(e) => act(() => api.triage(row.id, e.target.value || null))}>
          <option value="">No decision</option>
          <option value="reported">Reported</option>
          <option value="false_positive">False positive</option>
          <option value="duplicate">Duplicate</option>
        </select>
        {row.severity !== "Info" && row.status !== "resolved" && (
          <button type="button" className="filter-btn" disabled={busy} onClick={() => act(() => api.validate(row.id))}
                  title="Re-check against the live target (sends requests)">
            {busy ? "Working…" : row.validation ? "Recheck" : "Validate"}
          </button>
        )}
        {row.validation === "confirmed" && (
          <button type="button" className="filter-btn" onClick={() => api.report(row.id).then(setReport, (e) => setError(e.message))}>
            Draft report
          </button>
        )}
        <button type="button" className="filter-btn" onClick={() => navigator.clipboard?.writeText(row.evidence)}>Copy evidence</button>
      </div>
      {report && <pre className="evidence-block">{report.markdown}</pre>}
    </aside>
  );
}
