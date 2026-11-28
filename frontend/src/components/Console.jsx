import { timeShort } from "../format.js";

export function Console({ events, endRef }) {
  if (!events.length) {
    return (
      <div className="empty-state" style={{ paddingTop: 40 }}>
        <div className="glyph">▸</div>
        <div>Waiting for output…</div>
      </div>
    );
  }
  return (
    <div className="console">
      {events.map((e, i) => (
        <ConsoleLine key={i} e={e} />
      ))}
      <div ref={endRef} />
    </div>
  );
}

function ConsoleLine({ e }) {
  const ts = timeShort(e.timestamp);
  const mod = e.payload?.module;

  switch (e.event) {
    case "module_start":
      return (
        <div className="console-line">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>starting…
        </div>
      );
    case "tool_output":
      return (
        <div className="console-line">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>
          {e.payload.line}
        </div>
      );
    case "module_done":
      return (
        <div className="console-line ok">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>done in {e.payload.duration_s}s — {JSON.stringify(e.payload.result)}
        </div>
      );
    case "module_warning":
      return (
        <div className="console-line warn">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>
          {e.payload.message}
        </div>
      );
    case "module_retry":
      return (
        <div className="console-line warn">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>retry {e.payload.attempt} — {e.payload.error}
        </div>
      );
    case "module_failed":
      return (
        <div className="console-line fail">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>failed — {e.payload.error}
        </div>
      );
    case "module_skipped":
      return (
        <div className="console-line warn">
          <span className="ts">{ts}</span>
          <span className="module-tag">[{mod}]</span>skipped ({e.payload.reason})
        </div>
      );
    case "scan_complete":
      return (
        <div className="console-line ok">
          <span className="ts">{ts}</span>━━ scan complete · {e.payload.completed.length} done
          {e.payload.failed.length ? `, ${e.payload.failed.length} failed` : ""} ━━
        </div>
      );
    case "scan_stalled":
      return (
        <div className="console-line fail">
          <span className="ts">{ts}</span>━━ scan stalled · check module dependencies ━━
        </div>
      );
    default:
      return null;
  }
}

// ==================== tables ====================
