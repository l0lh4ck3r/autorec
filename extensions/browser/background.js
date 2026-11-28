// Records script/JSON/source-map URLs loaded by sites on your watch list.
// Nothing leaves the browser until you press "Send" in the popup, and only
// to the AutoRec API address you configured (default: your own machine).

const FILE_RE = /\.(?:js|mjs|map|json)(?:\?|$)/i;
const MAX_PER_DOMAIN = 2000;

function watchedDomain(host, watch) {
  return watch.find((d) => host === d || host.endsWith("." + d));
}

// Pages load many scripts at once; each read-modify-write of storage waits for
// the previous one, otherwise concurrent events overwrite each other's URLs.
let queue = Promise.resolve();

chrome.webRequest.onCompleted.addListener(
  (details) => {
    queue = queue.then(() => record(details)).catch((e) => console.warn("AutoRec capture:", e));
  },
  { urls: ["<all_urls>"], types: ["script", "xmlhttprequest", "other"] }
);

async function record(details) {
    if (details.statusCode !== 200 || details.tabId < 0) return;
    let url;
    try {
      url = new URL(details.url);
    } catch {
      return;
    }
    if (!/^https?:$/.test(url.protocol)) return;
    if (details.type !== "script" && !FILE_RE.test(url.pathname)) return;

    const { watch = [], captured = {} } = await chrome.storage.local.get(["watch", "captured"]);
    const domain = watchedDomain(url.hostname, watch);
    if (!domain) return;

    const list = captured[domain] || [];
    const clean = url.origin + url.pathname + url.search;
    if (list.includes(clean) || list.length >= MAX_PER_DOMAIN) return;
    list.push(clean);
    captured[domain] = list;
    await chrome.storage.local.set({ captured });
    chrome.action.setBadgeText({ text: String(Object.values(captured).reduce((n, l) => n + l.length, 0)) });
}
