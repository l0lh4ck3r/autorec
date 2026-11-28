import { useEffect, useState } from "react";
import { api } from "../api.js";
import { SEV_ORDER } from "../severity.js";

export function SeverityBar({ rows, onJump }) {
  const counts = {};
  for (const r of rows || []) {
    const s = r.severity || "info";
    const key = s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
    counts[key] = (counts[key] || 0) + 1;
  }
  const total = (rows || []).length;
  return (
    <button type="button" className="sevbar" onClick={onJump} title="View findings">
      <span className="sevbar-label">Findings</span>
      {total === 0 ? (
        <span className="sevbar-clean">none yet</span>
      ) : (
        SEV_ORDER.filter((s) => counts[s]).map((s) => (
          <span key={s} className={`badge ${s === "Info" ? "info" : s}`}>
            {counts[s]} {s.toLowerCase()}
          </span>
        ))
      )}
    </button>
  );
}

// ==================== console ====================

// ==================== partial / failed scans ====================

export function ScanProblem({ scan, onResumed }) {
  const [state, setState] = useState("");
  if (!scan.error || scan.status === "running" || scan.status === "completed") return null;
  async function resume() {
    setState("Resuming…");
    try {
      await api.resume(scan.id);
      setState("");
      onResumed();
    } catch (e) {
      setState(e.message);
    }
  }
  return (
    <div className="scan-problem" role="status">
      <span className="scan-problem-text">{scan.error}</span>
      {state && <span className="scan-problem-state">{state}</span>}
      <button type="button" className="filter-btn" onClick={resume} disabled={state === "Resuming…"}>
        Resume scan
      </button>
    </div>
  );
}

// ==================== what changed since the last scan ====================

export function SinceLastScan({ scan, scans, findings }) {
  const [diff, setDiff] = useState(null);
  // last finished full scan of this target (CVE-watch runs don't refresh the inventory)
  const prev = scans.find((s) => s.target === scan.target && s.id < scan.id && s.profile !== "cve_watch"
    && (s.status === "completed" || s.status === "partial"));
  useEffect(() => {
    setDiff(null);
    if (!prev) return;
    Promise.all([api.diff(scan.id, prev.id), api.findings(prev.id)])
      .then(([d, old]) => setDiff({ ...d, seen: new Set(old.map((f) => `${f.title}|${f.evidence}`)) }))
      .catch(() => setDiff(null));
  }, [scan.id, prev?.id]);
  if (!prev) return <div className="since-strip">First scan of this target: nothing to compare yet.</div>;
  if (!diff) return null;
  const rows = findings || [];
  const fresh = rows.filter((f) => f.source !== "js_monitor" && !diff.seen.has(`${f.title}|${f.evidence}`));
  const high = fresh.filter((f) => f.score >= 70).length;
  const jsEndpoints = rows.filter((f) => f.source === "js_monitor")
    .reduce((n, f) => n + (parseInt((f.title.match(/\((\d+)\)$/) || [])[1], 10) || 0), 0);
  return (
    <div className="since-strip" aria-label={`Changes since scan ${prev.id}`}>
      <span className="since-label">Since #{prev.id}</span>
      <Stat n={diff.new_assets.length} label="new assets" />
      <Stat n={diff.new_urls.length} label="new URLs" />
      <Stat n={fresh.length} label="new findings" extra={high ? `${high} high+` : ""} />
      <Stat n={jsEndpoints} label="new JS endpoints" />
    </div>
  );
}

function Stat({ n, label, extra }) {
  return (
    <span className={`since-stat${n ? " has" : ""}`}>
      <b>{n ? `+${n}` : 0}</b> {label}{extra && <em> · {extra}</em>}
    </span>
  );
}
