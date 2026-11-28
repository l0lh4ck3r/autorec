import { useState } from "react";
import { api } from "../api.js";
import { relTime } from "../format.js";

export function EmptyTab({ label }) {
  return (
    <div className="empty-state" style={{ paddingTop: 40 }}>
      <div className="glyph">∅</div>
      <div>No {label} yet</div>
    </div>
  );
}

// The actionable bit of an asset's extra JSON: the service on an open port
// ("redis"), or the WAF in front ("Cloudflare"). Shown as a tag so "host:6379"
// reads as "host:6379 redis".
function assetTag(r) {
  if (!r.extra) return "";
  let e;
  try { e = typeof r.extra === "string" ? JSON.parse(r.extra) : r.extra; } catch { return ""; }
  if (e.status_code) return [e.status_code, e.title].filter(Boolean).join(" · ");  // web hosts: status · page title
  return e.service || e.firewall || "";
}

export function AssetsTable({ rows, scanId }) {
  const [newOnly, setNewOnly] = useState(false);
  const [type, setType] = useState(null);
  const [favicons, setFavicons] = useState(null);
  if (!rows) return <EmptyTab label="assets" />;
  if (!rows.length) return <EmptyTab label="assets" />;
  const newCount = rows.filter((r) => r.new).length;
  const types = {};
  for (const r of rows) types[r.asset_type] = (types[r.asset_type] || 0) + 1;
  const shown = rows.filter((r) => (!newOnly || r.new) && (!type || r.asset_type === type));
  return (
    <>
    <div className="table-toolbar">
      <button type="button" className={`filter-btn${newOnly ? " active" : ""}`}
              onClick={() => setNewOnly(!newOnly)} disabled={!newCount} aria-pressed={newOnly}>
        New since last scan ({newCount})
      </button>
      <button type="button" className={`filter-btn${favicons ? " active" : ""}`} aria-pressed={!!favicons}
              onClick={async () => setFavicons(favicons ? null : await api.favicons(scanId).catch(() => []))}>
        Group by favicon
      </button>
    </div>
    {Object.keys(types).length > 1 && !favicons && (
      <div className="table-toolbar">
        <button type="button" className={`filter-btn${!type ? " active" : ""}`} aria-pressed={!type}
                onClick={() => setType(null)}>All ({rows.length})</button>
        {Object.entries(types).sort((a, b) => b[1] - a[1]).map(([t, n]) => (
          <button key={t} type="button" className={`filter-btn${type === t ? " active" : ""}`} aria-pressed={type === t}
                  onClick={() => setType(type === t ? null : t)}>{t} ({n})</button>
        ))}
      </div>
    )}
    {favicons && <FaviconGroups groups={favicons} />}
    {!favicons && (
    <table>
      <thead>
        <tr>
          <th>Type</th>
          <th>Value</th>
          <th>Details</th>
          <th>First Seen</th>
        </tr>
      </thead>
      <tbody>
        {shown.map((r) => (
          <tr key={r.id}>
            <td>{r.asset_type}</td>
            <td>
              {r.asset_value}
              {r.new ? <span className="badge Low risk-tag">NEW</span> : null}
            </td>
            <td className="details-cell" title={assetTag(r)}>{assetTag(r)}</td>
            <td>{relTime(r.first_seen)}</td>
          </tr>
        ))}
      </tbody>
    </table>
    )}
    </>
  );
}

function FaviconGroups({ groups }) {
  if (!groups.length) return <EmptyTab label="favicon hashes" />;
  return (
    <table>
      <thead>
        <tr>
          <th>Favicon hash</th>
          <th>Hosts</th>
          <th>URLs</th>
          <th>Shodan query</th>
        </tr>
      </thead>
      <tbody>
        {groups.map((g) => (
          <tr key={g.favicon}>
            <td>{g.favicon}</td>
            <td>{g.hosts}</td>
            <td style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                title={g.urls.join("\n")}>{g.urls.join(", ")}</td>
            <td>
              <button type="button" className="filter-btn" onClick={() => navigator.clipboard?.writeText(g.shodan)}
                      title={g.shodan}>Copy query</button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function UrlsTable({ rows }) {
  if (!rows || !rows.length) return <EmptyTab label="URLs" />;
  return (
    <table>
      <thead>
        <tr>
          <th>URL</th>
          <th>Source</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {rows.slice(0, 500).map((r) => (
          <tr key={r.id}>
            <td style={{ maxWidth: 560, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {r.url}
            </td>
            <td>{r.source || "—"}</td>
            <td>{r.status_code || "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function TechTable({ rows }) {
  if (!rows || !rows.length) return <EmptyTab label="technologies" />;
  return (
    <table>
      <thead>
        <tr>
          <th>Host</th>
          <th>Technology</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td>{r.host}</td>
            <td>{r.technology}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Screenshots({ rows }) {
  if (!rows || !rows.length) return <EmptyTab label="screenshots" />;
  return (
    <div className="screenshot-grid">
      {rows.map((r) => (
        <div className="screenshot-card" key={r.id}>
          <img src={`/screenshots/${r.image_path}`} alt={r.host} loading="lazy" />
          <div className="caption">{r.host}</div>
        </div>
      ))}
    </div>
  );
}

export function ParamsTable({ rows }) {
  if (!rows || !rows.length) return <EmptyTab label="parameters" />;
  return (
    <table>
      <thead>
        <tr>
          <th>Parameter</th>
          <th>URL</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td style={{ color: "var(--accent)", fontWeight: 600 }}>{r.parameter}</td>
            <td style={{ maxWidth: 560, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {r.url}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
