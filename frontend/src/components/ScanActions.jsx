import { useState } from "react";
import { api } from "../api.js";

const MONITOR_CHOICES = [["", "Not monitored"], [6, "Re-scan every 6h"], [24, "Re-scan daily"], [168, "Re-scan weekly"]];

export function ScanActions({ scan, onStarted, onStopped, onDeleted }) {
  const [state, setState] = useState("");
  const [hours, setHours] = useState(scan.options?.monitor_hours || "");
  const busy = scan.status === "running" || scan.status === "queued";

  async function rescan() {
    setState("Starting…");
    try {
      const res = await api.rescan(scan.id);
      setState(res.status === "queued" ? "Queued" : "");
      await onStarted(res.scan_id);
    } catch (e) {
      setState(e.message);
    }
  }

  async function stop() {
    setState("Stopping…");
    try {
      await api.stop(scan.id);
      setState("");
      onStopped();
    } catch (e) {
      setState(e.message);
    }
  }

  async function remove() {
    if (!window.confirm(`Delete scan #${scan.id} of ${scan.target}? Its results and output files are removed. You cannot undo this.`)) return;
    setState("Deleting…");
    try {
      await api.deleteScan(scan.id);
      await onDeleted();
    } catch (e) {
      setState(e.message);
    }
  }

  async function monitor(e) {
    const value = e.target.value;
    setHours(value);
    try {
      await api.monitor(scan.id, Number(value) || 0);
      setState(value ? "Monitoring on" : "Monitoring off");
    } catch (err) {
      setState(err.message);
    }
  }

  return (
    <div className="scan-actions">
      {state && <span className="scan-problem-state" role="status">{state}</span>}
      <select className="field-select compact" value={hours} onChange={monitor} aria-label="Monitoring">
        {MONITOR_CHOICES.map(([v, l]) => <option key={l} value={v}>{l}</option>)}
      </select>
      {busy ? (
        <button type="button" className="filter-btn danger" onClick={stop} disabled={state === "Stopping…"}
                aria-label="Stop scan" title="Finished modules are kept; Resume continues later.">Stop</button>
      ) : (
        <button type="button" className="filter-btn" onClick={rescan}
                title="Run again with the same inputs and options">Rescan</button>
      )}
      {!busy && (
        <button type="button" className="filter-btn danger" onClick={remove} aria-label="Delete scan">Delete</button>
      )}
      <details className="export-menu">
        <summary className="filter-btn">Export</summary>
        <div className="export-list">
          {["findings", "intel", "urls", "assets"].map((k) => (
            <span key={k}>
              {k}: <a href={api.exportUrl(scan.id, k, "csv")} download>CSV</a> · <a href={api.exportUrl(scan.id, k, "json")} download>JSON</a>
            </span>
          ))}
        </div>
      </details>
    </div>
  );
}

// ==================== derived module pipeline state ====================
