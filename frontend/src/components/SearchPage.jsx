import { useEffect, useState } from "react";
import { api } from "../api.js";
import { CATEGORIES, label } from "../intel.js";

// Reverse search: which file, in which scan, exposed a value.
export default function SearchPage({ initial, guide, onOpenScan }) {
  const [q, setQ] = useState(initial || "");
  const [category, setCategory] = useState("");
  const [rows, setRows] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(value = q) {
    const query = value.trim();
    if (query.length < 2) {
      setError("Type at least 2 characters.");
      return;
    }
    setError("");
    setBusy(true);
    try {
      setRows(await api.search(query, category));
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (initial) {
      setQ(initial);
      run(initial);
    }
  }, [initial]);  // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="page">
      <h1 className="page-title">Reverse search</h1>
      {guide && (
        <p className="hint">Find where a value came from across every scan: an API path (<code>/api/admin</code>),
          a key prefix (<code>AKIA</code>), a domain, a package name. Each hit names the file that contained it.</p>
      )}
      <form className="search-bar" onSubmit={(e) => { e.preventDefault(); run(); }}>
        <input className="field-input" type="search" value={q} onChange={(e) => setQ(e.target.value)} autoFocus
               placeholder="/api/admin, @company/, s3://, internal…" aria-label="Value to search for" spellCheck={false} />
        <select className="field-select" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
          <option value="">All categories</option>
          {Object.keys(CATEGORIES).map((k) => <option key={k} value={k}>{label(k)}</option>)}
        </select>
        <button className="btn-run" type="submit" disabled={busy}>{busy ? "Searching…" : "Search"}</button>
      </form>
      {error && <div className="form-error" role="alert">{error}</div>}
      {rows && !rows.length && <div className="state">No scan has seen “{q.trim()}”.</div>}
      {rows && rows.length > 0 && (
        <>
          <p className="hint">{rows.length}{rows.length === 500 ? "+" : ""} hit(s), newest scans first.</p>
          <table>
            <thead><tr><th>Scan</th><th>Category</th><th>Value</th><th>Found in</th></tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={`${r.scan_id}-${r.category}-${r.value}-${r.source_url}-${i}`}>
                  <td>
                    <button type="button" className="link-btn" onClick={() => onOpenScan(r.scan_id)}>
                      #{r.scan_id} {r.target === "code-scan.local" ? "code scan" : r.target}
                    </button>
                  </td>
                  <td>{label(r.category)}</td>
                  <td className="mono value-cell">{r.value}</td>
                  <td className="mono value-cell" title={r.source_url}>{r.source_url}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
