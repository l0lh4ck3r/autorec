const DEFAULT_API = "http://127.0.0.1:8000";
const $ = (id) => document.getElementById(id);

function setStatus(text, kind = "") {
  $("status").textContent = text;
  $("status").className = kind;
}

async function load() {
  const { apiUrl = DEFAULT_API, apiToken = "", watch = [], captured = {} } =
    await chrome.storage.local.get(["apiUrl", "apiToken", "watch", "captured"]);
  $("api").value = apiUrl;
  $("token").value = apiToken;
  $("watch").value = watch.join("\n");
  renderCaptured(captured);
}

function renderCaptured(captured) {
  const list = $("captured");
  list.replaceChildren();
  const entries = Object.entries(captured).filter(([, urls]) => urls.length);
  for (const [domain, urls] of entries) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = domain;
    const count = document.createElement("span");
    count.className = "count";
    count.textContent = `${urls.length} file${urls.length === 1 ? "" : "s"}`;
    li.append(name, count);
    list.append(li);
  }
  $("send").disabled = entries.length === 0;
}

function cleanDomains(text) {
  return text
    .split(/[\n,\s]+/)
    .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
    .filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d));
}

async function apiBase() {
  const value = $("api").value.trim().replace(/\/+$/, "") || DEFAULT_API;
  await chrome.storage.local.set({ apiUrl: value });
  return value;
}

// The API refuses browser origins it doesn't know; explain the one-line fix.
function explain(status, detail) {
  if (status === 403 && /origin/i.test(detail)) {
    const origin = location.origin;
    return `AutoRec refused this extension (${origin}).\nAdd it to AUTOREC_ALLOWED_ORIGINS in docker-compose.yml, e.g.\nAUTOREC_ALLOWED_ORIGINS=http://127.0.0.1:8081,${origin}\nthen restart the backend.`;
  }
  if (status === 401) return "AutoRec needs its API token. Paste it in the API token box.";
  if (status === 429) return "AutoRec is busy (too many scans running). Try again in a minute.";
  return `AutoRec said: ${detail || status}`;
}

async function startUrlScan(urls) {
  const base = await apiBase();
  const token = $("token").value.trim();
  await chrome.storage.local.set({ apiToken: token });
  let res;
  try {
    res = await fetch(`${base}/api/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-AutoRec-Client": "extension",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ mode: "url", urls }),
    });
  } catch {
    throw new Error(`Can't reach AutoRec at ${base}. Is the backend running?`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(explain(res.status, body.detail));
  return body;
}

function started(body) {
  const ids = (body.scans || [body.scan_id]).map((i) => `#${i}`).join(", ");
  const queued = body.queued && body.queued.length ? ` (${body.queued.length} queued)` : "";
  return `Started scan ${ids}${queued}. Open the AutoRec dashboard to watch it.`;
}

$("watch").addEventListener("change", async () => {
  const watch = cleanDomains($("watch").value);
  $("watch").value = watch.join("\n");
  await chrome.storage.local.set({ watch });
  setStatus(watch.length ? `Watching ${watch.length} domain(s). Browse the site to capture its JS.` : "Not capturing.");
});

$("scan-tab").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !/^https?:/.test(tab.url || "")) {
    setStatus("This tab isn't a web page.", "err");
    return;
  }
  setStatus("Sending…");
  try {
    setStatus(started(await startUrlScan([tab.url])), "ok");
  } catch (e) {
    setStatus(e.message, "err");
  }
});

$("send").addEventListener("click", async () => {
  const { captured = {} } = await chrome.storage.local.get("captured");
  const urls = Object.values(captured).flat().slice(0, 1000);
  if (!urls.length) return;
  $("send").disabled = true;
  setStatus(`Sending ${urls.length} file(s)…`);
  try {
    const body = await startUrlScan(urls);
    // Only what was sent: the rest (over the 1000 limit, or captured meanwhile) stays.
    const sent = new Set(urls);
    const { captured: now = {} } = await chrome.storage.local.get("captured");
    const left = Object.fromEntries(Object.entries(now)
      .map(([domain, list]) => [domain, list.filter((u) => !sent.has(u))])
      .filter(([, list]) => list.length));
    await chrome.storage.local.set({ captured: left });
    const remaining = Object.values(left).reduce((n, l) => n + l.length, 0);
    chrome.action.setBadgeText({ text: remaining ? String(remaining) : "" });
    renderCaptured(left);
    setStatus(started(body) + (remaining ? ` ${remaining} file(s) still to send.` : ""), "ok");
  } catch (e) {
    setStatus(e.message, "err");
    $("send").disabled = false;
  }
});

$("clear").addEventListener("click", async () => {
  await chrome.storage.local.set({ captured: {} });
  chrome.action.setBadgeText({ text: "" });
  renderCaptured({});
  setStatus("Cleared.");
});

load();
