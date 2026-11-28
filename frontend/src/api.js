const BASE = "/api";

// The API rejects state-changing requests without this header (cross-site protection).
const CLIENT_HEADER = { "X-AutoRec-Client": "dashboard" };

// What a person should read when a request fails. The server's own detail is
// kept for 4xx (it says what to fix); 5xx and network errors get a plain hint.
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function friendly(status, detail) {
  if (status === 429) return detail || "Too many scans are running. Wait for one to finish, then try again.";
  if (status === 403) return detail || "The API refused this request (origin or client header).";
  if (status === 404) return detail || "Not found. It may have been deleted.";
  if (status === 413) return "That upload is too large. Code scans take up to 5 MB.";
  if (status >= 500) return "The backend hit an error. Check its log, then try again.";
  return detail || `Request failed (${status}).`;
}

async function req(path, options = {}) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...options,
      headers: { ...CLIENT_HEADER, ...(options.headers || {}) },
    });
  } catch {
    throw new ApiError("Can't reach the AutoRec API. Is the backend running?", 0);
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const detail = typeof body.detail === "string" ? body.detail : "";
    if (res.status === 401 && path !== "/login") window.dispatchEvent(new Event("autorec:unauthorized"));
    throw new ApiError(friendly(res.status, detail), res.status);
  }
  return res.json();
}

const post = (path, body) =>
  req(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

export const api = {
  login: (token) => post("/login", { token }),
  triage: (findingId, status) => post(`/findings/${findingId}/triage`, { status }),
  profiles: () => req("/profiles"),
  listScans: () => req("/scans?counts=true&limit=500"),
  getScan: (id) => req(`/scans/${id}`),
  createScan: (target, profile, options) => post("/scans", { target, profile, options }),
  // mode: url | code | bulk, with urls / code / lines as the server expects
  launch: (body) => post("/scans", body),
  rescan: (id) => post(`/scans/${id}/rescan`),
  deleteScan: (id) => req(`/scans/${id}`, { method: "DELETE" }),
  monitor: (id, hours) => post(`/scans/${id}/monitor`, { hours }),
  monitors: () => req("/monitors"),
  intelCounts: (id) => req(`/scans/${id}/intel`),
  intel: (id, category, q = "", offset = 0, limit = 200) =>
    req(`/scans/${id}/intel/${category}?q=${encodeURIComponent(q)}&offset=${offset}&limit=${limit}`),
  search: (q, category) =>
    req(`/search?q=${encodeURIComponent(q)}${category ? `&category=${category}` : ""}&limit=500`),
  exportUrl: (id, kind, format = "csv", category = "") =>
    `${BASE}/scans/${id}/export?kind=${kind}&format=${format}${category ? `&category=${category}` : ""}`,
  rules: () => req("/rules"),
  addRule: (rule) => post("/rules", rule),
  testRule: (pattern, sample) => post("/rules/test", { pattern, sample }),
  toggleRule: (id, enabled) => post(`/rules/${id}`, { enabled }),
  deleteRule: (id) => req(`/rules/${id}`, { method: "DELETE" }),
  assets: (id) => req(`/scans/${id}/assets`),
  urls: (id) => req(`/scans/${id}/urls`),
  technologies: (id) => req(`/scans/${id}/technologies`),
  findings: (id) => req(`/scans/${id}/findings`),
  screenshots: (id) => req(`/scans/${id}/screenshots`),
  parameters: (id) => req(`/scans/${id}/parameters`),
  events: (id) => req(`/scans/${id}/events`),
  resume: (id) => req(`/scans/${id}/resume`, { method: "POST" }),
  stop: (id) => req(`/scans/${id}/stop`, { method: "POST" }),
  schedules: () => req("/schedules"),
  diff: (id, against) => req(`/scans/${id}/diff?against=${against}`),
  favicons: (id) => req(`/scans/${id}/favicons`),
  validate: (findingId) => req(`/findings/${findingId}/validate`, { method: "POST" }),
  report: (findingId) => req(`/findings/${findingId}/report`),
  allFindings: (params = {}) => req(`/findings?${new URLSearchParams(Object.entries(params).filter(([, v]) => v))}`),
  overview: (days = 30) => req(`/overview?days=${days}`),
};

export function connectScanSocket(scanId, onMessage) {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${window.location.host}/ws/scans/${scanId}`);
  ws.onmessage = (evt) => {
    try {
      onMessage(JSON.parse(evt.data));
    } catch {
      /* ignore malformed frame */
    }
  };
  return ws;
}
