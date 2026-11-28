import { useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { CATEGORIES, GROUPS, HEADLINE, label } from "../intel.js";

const PAGE = 200;

// Why there's no intel, in words, from the javascript module's summary.
function emptyReason(js) {
  if (!js) return null;
  if (js.reason === "not-in-profile") return "This profile doesn't analyse JavaScript. Run a deep scan, a URL scan or a code scan.";
  if (js.reason === "pending") return "JavaScript analysis hasn't run yet. Results appear here when it finishes.";
  if (js.reason === "did-not-run") return "JavaScript analysis didn't run (the scan stopped or a module before it failed).";
  if (!js.js_urls_found && !js.downloaded) return "No JavaScript files were found on the live hosts or in the URL archives.";
  if (!js.downloaded) return `Found ${js.js_urls_found} JavaScript file(s) but none could be downloaded (timeouts or errors: see Console).`;
  return `Analysed ${js.downloaded} file(s); nothing matched the intel categories.`;
}

export default function IntelView({ scanId, guide, refreshKey, onSearch, jsInfo }) {
  const [counts, setCounts] = useState(null);
  const [error, setError] = useState("");
  const [category, setCategory] = useState(null);

  useEffect(() => {
    let live = true;
    setError("");
    api.intelCounts(scanId)
      .then((c) => {
        if (!live) return;
        setCounts(c);
        // keep the open category; otherwise lead with the first one that has data
        setCategory((cur) => cur || HEADLINE.find((k) => c[k]) || Object.keys(c).find((k) => c[k]) || "endpoints");
      })
      .catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [scanId, refreshKey]);

  useEffect(() => setCategory(null), [scanId]);

  if (error) return <div className="state error" role="alert">Couldn't load JS intel: {error}</div>;
  if (!counts) return <div className="state" aria-busy="true">Loading JS intel…</div>;
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (!total) {
    return (
      <div className="empty-state" style={{ paddingTop: 40 }}>
        <div className="glyph">{"{ }"}</div>
        <div>No JS intel for this scan.</div>
        <p className="hint" style={{ maxWidth: 460, textAlign: "center" }}>
          {emptyReason(jsInfo) || "JS intel comes from the javascript module (deep, URL and code scans)."}
        </p>
      </div>
    );
  }

  return (
    <>
      <div className="tiles" role="list" aria-label="What the JavaScript exposed">
        {HEADLINE.map((key) => (
          <button key={key} type="button" role="listitem"
                  className={`tile${counts[key] ? " has" : ""}${category === key ? " active" : ""}`}
                  onClick={() => setCategory(key)} aria-pressed={category === key}>
            <span className="tile-n">{counts[key] || 0}</span>
            <span className="tile-label">{label(key)}</span>
          </button>
        ))}
      </div>
      <div className="intel">
        <nav className="intel-rail" aria-label="Intel categories">
          {GROUPS.map((g) => {
            const keys = Object.keys(CATEGORIES).filter((k) => CATEGORIES[k].group === g.key && (counts[k] || !guide));
            if (!keys.length) return null;
            return (
              <div key={g.key} className="rail-group">
                <div className="rail-title">{g.label}</div>
                {keys.map((k) => (
                  <button key={k} type="button" className={`rail-item${category === k ? " active" : ""}${counts[k] ? "" : " zero"}`}
                          onClick={() => setCategory(k)} aria-current={category === k ? "true" : undefined}>
                    <span>{label(k)}</span>
                    <span className="rail-count">{counts[k] || 0}</span>
                  </button>
                ))}
              </div>
            );
          })}
        </nav>
        {category && (
          <IntelPane key={`${scanId}-${category}`} scanId={scanId} category={category} total={counts[category] || 0}
                     guide={guide} onSearch={onSearch} refreshKey={refreshKey} />
        )}
      </div>
    </>
  );
}

function IntelPane({ scanId, category, total, guide, onSearch, refreshKey }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(null);
  const meta = CATEGORIES[category] || {};

  useEffect(() => {
    const t = setTimeout(() => { setQuery(q.trim()); setOffset(0); }, 250);  // debounce typing
    return () => clearTimeout(t);
  }, [q]);

  useEffect(() => {
    let live = true;
    setError("");
    api.intel(scanId, category, query, offset, PAGE)
      .then((d) => live && setData(d))
      .catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [scanId, category, query, offset, refreshKey]);

  const pages = useMemo(() => (data ? Math.ceil(data.total / PAGE) : 0), [data]);

  return (
    <section className="intel-pane" aria-label={label(category)}>
      <div className="pane-head">
        <h2>{label(category)} <span className="pane-count">{total}</span></h2>
        <div className="pane-actions">
          <a className="filter-btn" href={api.exportUrl(scanId, "intel", "csv", category)} download>Export CSV</a>
          <a className="filter-btn" href={api.exportUrl(scanId, "intel", "json", category)} download>JSON</a>
        </div>
      </div>
      {guide && meta.why && (
        <div className="explain">
          <p><b>Why it matters.</b> {meta.why}</p>
          <p><b>Try next.</b> {meta.next}</p>
        </div>
      )}
      <input className="field-input pane-search" type="search" placeholder={`Filter ${label(category).toLowerCase()}…`}
             aria-label={`Filter ${label(category)}`} value={q} onChange={(e) => setQ(e.target.value)} spellCheck={false} />

      {error && <div className="state error" role="alert">{error}</div>}
      {!data && !error && <div className="state" aria-busy="true">Loading…</div>}
      {data && data.rows.length === 0 && (
        <div className="state">{query ? `Nothing matches "${query}".` : "Nothing in this category."}</div>
      )}
      {data && data.rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Value</th>
              <th className="num">Files</th>
              <th><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {data.rows.map((r) => (
              <IntelRow key={r.value} row={r} open={open === r.value}
                        onToggle={() => setOpen(open === r.value ? null : r.value)} onSearch={onSearch} />
            ))}
          </tbody>
        </table>
      )}
      {pages > 1 && (
        <div className="pager">
          <button type="button" className="filter-btn" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>← Prev</button>
          <span>Page {offset / PAGE + 1} of {pages}</span>
          <button type="button" className="filter-btn" disabled={offset + PAGE >= data.total}
                  onClick={() => setOffset(offset + PAGE)}>Next →</button>
        </div>
      )}
    </section>
  );
}

function IntelRow({ row, open, onToggle, onSearch }) {
  return (
    <>
      <tr>
        <td className="mono value-cell">{row.value}</td>
        <td className="num">{row.files}</td>
        <td className="actions">
          <button type="button" className="filter-btn" onClick={onToggle} aria-expanded={open}>
            {open ? "Hide files" : "Found in"}
          </button>{" "}
          <button type="button" className="filter-btn" onClick={() => onSearch(row.value)}>All scans</button>{" "}
          <button type="button" className="filter-btn" onClick={() => navigator.clipboard?.writeText(row.value)}
                  aria-label={`Copy ${row.value}`}>Copy</button>
        </td>
      </tr>
      {open && (
        <tr className="sources-row">
          <td colSpan={3}>
            <ul className="sources">
              {row.sources.map((s) => <li key={s} className="mono">{s}</li>)}
              {row.files > row.sources.length && <li className="hint">…and {row.files - row.sources.length} more</li>}
            </ul>
          </td>
        </tr>
      )}
    </>
  );
}
