import { useEffect, useState } from "react";
import { api } from "../api.js";

function every(hours) {
  if (hours % 168 === 0) return `every ${hours / 168 === 1 ? "week" : `${hours / 168} weeks`}`;
  if (hours % 24 === 0) return hours === 24 ? "daily" : `every ${hours / 24} days`;
  return `every ${hours}h`;
}

export default function MonitorsPage({ guide, onOpenScan }) {
  const [rows, setRows] = useState(null);
  const [schedules, setSchedules] = useState(null);
  const [error, setError] = useState("");

  const load = () => api.monitors().then(setRows).catch((e) => setError(e.message));
  useEffect(() => {
    load();
    api.schedules().then(setSchedules).catch((e) => setError(e.message));
  }, []);

  async function stop(id) {
    setError("");
    try {
      await api.monitor(id, 0);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="page">
      <h1 className="page-title">Monitoring</h1>
      {guide && (
        <p className="hint">Monitored scans re-run on their own with the same inputs and options. Anything new
          since the last run (endpoints, packages, cloud assets, findings) is flagged, and sent to your webhook or
          Jira/Linear if the program file sets one. Turn it on with “Re-scan” in a scan's options, or from a scan's top bar.
          Domains can also use <code>rescan_hours</code> in their program file.</p>
      )}
      {error && <div className="form-error" role="alert">{error}</div>}
      {!rows && !error && <div className="state" aria-busy="true">Loading…</div>}
      <h2 className="section-title">From the dashboard</h2>
      {rows && !rows.length && <div className="state">No scan is monitored from the dashboard.</div>}
      {rows && rows.length > 0 && (
        <table>
          <thead><tr><th>Target</th><th>Type</th><th>Schedule</th><th>Last run</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {rows.map((s) => (
              <tr key={s.id}>
                <td>
                  <button type="button" className="link-btn" onClick={() => onOpenScan(s.id)}>
                    {s.target === "code-scan.local" ? "code scan" : s.target}
                  </button>
                </td>
                <td>{s.profile}</td>
                <td>{every(s.options.monitor_hours)}</td>
                <td>{new Date(s.started_at).toLocaleString()}</td>
                <td><span className={`status-dot ${s.status}`} /> {s.status}</td>
                <td className="actions"><button type="button" className="filter-btn" onClick={() => stop(s.id)}>Stop</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2 className="section-title">From program files</h2>
      {guide && <p className="hint">Set with <code>rescan_hours</code> or <code>cve_watch_hours</code> in
        <code> backend/programs/&lt;target&gt;.yaml</code>. Edit the file to change or stop them.</p>}
      {!schedules && !error && <div className="state" aria-busy="true">Loading…</div>}
      {schedules && !schedules.length && <div className="state">No program file schedules a scan.</div>}
      {schedules && schedules.length > 0 && (
        <table>
          <thead><tr><th>Target</th><th>Scan</th><th>Schedule</th><th>Last run</th><th>Next due</th></tr></thead>
          <tbody>
            {schedules.map((s) => (
              <tr key={`${s.target}-${s.kind}`}>
                <td>
                  {s.last_scan ? (
                    <button type="button" className="link-btn" onClick={() => onOpenScan(s.last_scan.id)}>{s.target}</button>
                  ) : s.target}
                </td>
                <td>{s.kind === "cve_watch" ? "CVE-watch" : s.profile}</td>
                <td>{every(s.hours)}</td>
                <td>{s.last_scan ? (<><span className={`status-dot ${s.last_scan.status}`} /> {new Date(s.last_scan.started_at).toLocaleString()}</>) : "never"}</td>
                <td>{s.next_due ? new Date(s.next_due).toLocaleString() : "next check (within a minute)"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
