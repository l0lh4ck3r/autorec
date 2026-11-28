
export function deriveModuleStates(events) {
  const states = {};
  for (const e of events) {
    states[e.payload?.module] = states[e.payload?.module] || "pending";
  }
  return events.reduce(applyEvent, {});
}

export function applyEvent(states, msg) {
  const mod = msg.payload?.module;
  if (!mod) return states;
  const next = { ...states };
  if (msg.event === "module_start") next[mod] = "running";
  if (msg.event === "module_done") next[mod] = "done";
  if (msg.event === "module_failed") next[mod] = "failed";
  if (msg.event === "module_skipped") next[mod] = "failed";
  return next;
}

// Once a scan has ended (stopped, failed), a module still marked "running" was cut off.
export function settled(states) {
  return Object.fromEntries(Object.entries(states).map(([m, st]) => [m, st === "running" ? "pending" : st]));
}

// Modules that reported a problem (a timeout, a missing tool, partial results), or
// "skipped": the module chose not to run (not configured, or it would leak headers).
// A skip is not a problem, so a real warning from the same module wins over it.
export function warnedModules(events) {
  const out = {};
  for (const e of events) {
    if (e.event === "module_warning" && e.payload?.module) {
      const m = e.payload.message || "";
      const kind = /timed out/i.test(m) ? "timed out" : /^skipped\b/i.test(m) ? "skipped" : "warning";
      const was = out[e.payload.module];
      if (!was || was === "skipped") out[e.payload.module] = kind;
    }
  }
  return out;
}

export function since(iso) {
  if (!iso) return "";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}

// One line that answers "how far along is it, and is anything wrong?" while a scan runs.
export function ScanProgress({ modules, states, events, onConsole }) {
  if (!modules.length) return null;
  const done = modules.filter((m) => states[m] === "done").length;
  const failed = modules.filter((m) => states[m] === "failed");
  const running = modules.filter((m) => states[m] === "running");
  const startedAt = {};
  for (const e of events) if (e.event === "module_start") startedAt[e.payload?.module] = e.timestamp;
  const warned = warnedModules(events);
  const problems = [...failed.map((m) => [m, "failed"]),
                    ...Object.entries(warned).filter(([m, why]) => !failed.includes(m) && why !== "skipped")];
  const skipped = Object.keys(warned).filter((m) => warned[m] === "skipped");
  return (
    <div className="scan-progress" role="status">
      <span className="progress-count"><b>{done + failed.length}</b>/{modules.length} modules finished</span>
      <span className="progress-bar" aria-hidden="true">
        <span style={{ width: `${((done + failed.length) / modules.length) * 100}%` }} />
      </span>
      {problems.length > 0 && (
        <button type="button" className="progress-problems" onClick={onConsole} title="Open the Console for details">
          ⚠ {problems.map(([m, why]) => `${m} ${why}`).join(" · ")}
        </button>
      )}
      {skipped.length > 0 && (
        <span className="progress-skipped" title="These modules chose not to run. The Console says why.">
          skipped: {skipped.join(", ")}
        </span>
      )}
      {running.length > 0 && (
        <span className="progress-running">
          running: {running.map((m) => `${m}${startedAt[m] ? ` (${since(startedAt[m])})` : ""}`).join(", ")}
        </span>
      )}
    </div>
  );
}

// Why JS Intel is empty, from the javascript module's own summary.
export function jsModuleInfo(events, modules, status) {
  if (!modules.includes("javascript")) return { reason: "not-in-profile" };
  const done = [...events].reverse().find((e) => e.event === "module_done" && e.payload?.module === "javascript");
  if (!done) return { reason: status === "running" || status === "queued" ? "pending" : "did-not-run" };
  return { reason: "ran", ...(done.payload.result || {}) };
}

export function Pipeline({ modules, states, warned = {} }) {
  if (!modules.length) return null;
  return (
    <div className="pipeline">
      {modules.map((name, i) => (
        <div key={name} style={{ display: "flex", alignItems: "center" }}>
          <div className={`pipeline-node ${states[name] || "pending"}${warned[name] && states[name] !== "failed"
            ? (warned[name] === "skipped" ? " skipped" : " warn") : ""}`}
               title={warned[name] ? `${name}: ${warned[name]} (see Console)` : undefined}>
            <span className="pip" />
            {name}
          </div>
          {i < modules.length - 1 && <div className="pipeline-connector" />}
        </div>
      ))}
    </div>
  );
}

// ==================== severity headline ====================
