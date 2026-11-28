export function timeShort(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function profileLabel(p) {
  return { cve_watch: "CVE-watch", url_scan: "URL scan", code_scan: "code scan" }[p] || p;
}

const CODE_TARGET = "code-scan.local";

export const targetLabel = (t) => (t === CODE_TARGET ? "Code scans" : t);

export function relTime(iso) {
  if (!iso) return "";
  const diff = (Date.now() - new Date(iso).getTime()) / 1000;
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}
