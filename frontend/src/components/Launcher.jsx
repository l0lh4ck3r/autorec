import { useState } from "react";
import { api } from "../api.js";

const MODES = [
  { key: "domain", label: "Domain", hint: "Full recon of a domain: subdomains, live hosts, crawl, JS, vulnerabilities." },
  { key: "url", label: "URL", hint: "Analyse specific pages or JS files. Pages are fetched and every script they load is followed." },
  { key: "code", label: "Code", hint: "Paste or upload code (a bundle, a config). Nothing is sent to the target." },
  { key: "bulk", label: "Bulk", hint: "Many domains and/or URLs at once. Extra scans wait in a queue." },
];
const EXTENSIONS = ["js", "mjs", "map", "json", "txt", "xml", "html", "php", "aspx", "xhtml"];
const DEFAULT_EXT = ["js", "mjs", "map", "json"];
const MONITOR = [
  { value: "", label: "Off" }, { value: 6, label: "Every 6 hours" }, { value: 12, label: "Every 12 hours" },
  { value: 24, label: "Daily" }, { value: 168, label: "Weekly" },
];
const MAX_CODE_BYTES = 5 * 1024 * 1024;

function readFiles(fileList) {
  return Promise.all([...fileList].map((f) => f.text().then((content) => ({ name: f.name, content }))));
}

function parseHeaders(text) {
  const headers = {};
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const i = line.indexOf(":");
    if (i < 1) throw new Error(`Header "${line.trim()}" needs the form Name: value`);
    headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return headers;
}

export default function Launcher({ profiles, guide, onLaunched }) {
  const [mode, setMode] = useState("domain");
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState("quick");
  const [text, setText] = useState("");
  const [codeFiles, setCodeFiles] = useState([]);
  const [opts, setOpts] = useState({ depth: "", extensions: DEFAULT_EXT, keywords: "", headers: "",
                                     max_files: "", waf_retry: false, monitor_hours: "" });
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  const domainProfiles = Object.entries(profiles).filter(([, p]) => !p.mode || p.mode === "domain");
  const set = (key) => (e) => setOpts({ ...opts, [key]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const toggleExt = (ext) => setOpts({
    ...opts, extensions: opts.extensions.includes(ext) ? opts.extensions.filter((e) => e !== ext) : [...opts.extensions, ext],
  });

  function buildOptions() {
    const o = {};
    if (opts.depth && (mode === "domain" || mode === "bulk")) o.depth = Number(opts.depth);
    if (opts.max_files) o.max_files = Number(opts.max_files);
    if (opts.monitor_hours) o.monitor_hours = Number(opts.monitor_hours);
    if (opts.waf_retry) o.waf_retry = true;
    const sameExt = opts.extensions.length === DEFAULT_EXT.length && DEFAULT_EXT.every((e) => opts.extensions.includes(e));
    if (!sameExt) {
      if (!opts.extensions.length) throw new Error("Pick at least one file type to collect.");
      o.extensions = opts.extensions;
    }
    const keywords = opts.keywords.split(",").map((k) => k.trim()).filter(Boolean);
    if (keywords.length) o.keywords = keywords;
    const headers = parseHeaders(opts.headers);
    if (Object.keys(headers).length) o.headers = headers;
    return o;
  }

  async function submit(e) {
    e.preventDefault();
    setError("");
    setNotice("");
    let body;
    try {
      const options = buildOptions();
      if (mode === "domain") {
        if (!target.trim()) throw new Error("Enter a domain, e.g. example.com");
        body = { mode, target: target.trim(), profile, options };
      } else if (mode === "url" || mode === "bulk") {
        if (!text.trim()) throw new Error(mode === "url" ? "Enter at least one URL." : "Enter domains or URLs, one per line.");
        body = mode === "url" ? { mode, urls: text, options } : { mode, lines: text, profile, options };
      } else {
        const files = [...codeFiles];
        if (text.trim()) files.unshift({ name: "pasted.js", content: text });
        if (!files.length) throw new Error("Paste some code or choose files.");
        const size = files.reduce((n, f) => n + new Blob([f.content]).size, 0);
        if (size > MAX_CODE_BYTES) throw new Error("Code scans take up to 5 MB in total.");
        body = { mode, code: files, options };
      }
    } catch (err) {
      setError(err.message);
      return;
    }
    setBusy(true);
    try {
      const res = await api.launch(body);
      const count = res.scans ? res.scans.length : 1;
      const queued = res.queued?.length || 0;
      setNotice(count > 1 ? `Started ${count - queued} scan(s)${queued ? `, ${queued} queued` : ""}.` : "");
      setTarget("");
      setText("");
      setCodeFiles([]);
      onLaunched(res.scan_id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function loadIntoText(e) {
    const [file] = e.target.files;
    if (file) setText(await file.text());
    e.target.value = "";
  }

  async function loadCode(e) {
    setCodeFiles(await readFiles(e.target.files));
    e.target.value = "";
  }

  const current = MODES.find((m) => m.key === mode);
  return (
    <form className="scan-form" onSubmit={submit} noValidate>
      <div className="mode-tabs" role="tablist" aria-label="Scan type">
        {MODES.map((m) => (
          <button key={m.key} type="button" role="tab" aria-selected={mode === m.key}
                  className={`mode-tab${mode === m.key ? " active" : ""}`}
                  onClick={() => { setMode(m.key); setError(""); setNotice(""); }}>
            {m.label}
          </button>
        ))}
      </div>
      {guide && <p className="hint">{current.hint}</p>}

      {mode === "domain" && (
        <div>
          <label className="field-label" htmlFor="target">Target</label>
          <input id="target" className="field-input" placeholder="example.com" value={target}
                 onChange={(e) => setTarget(e.target.value)} spellCheck={false} autoComplete="off" />
        </div>
      )}

      {(mode === "url" || mode === "bulk") && (
        <div>
          <label className="field-label" htmlFor="lines">{mode === "url" ? "URLs, one per line" : "Domains and/or URLs, one per line"}</label>
          <textarea id="lines" className="field-input field-area" rows={4} value={text} spellCheck={false}
                    onChange={(e) => setText(e.target.value)}
                    placeholder={mode === "url" ? "https://app.example.com/\nhttps://app.example.com/static/main.js"
                                                : "example.com\nother-target.org\nhttps://app.example.com/main.js"} />
          <label className="file-pick">
            Load from a .txt file
            <input type="file" accept=".txt,text/plain" onChange={loadIntoText} />
          </label>
        </div>
      )}

      {mode === "code" && (
        <div>
          <label className="field-label" htmlFor="code">Code</label>
          <textarea id="code" className="field-input field-area" rows={5} value={text} spellCheck={false}
                    onChange={(e) => setText(e.target.value)} placeholder="Paste JavaScript, JSON or config here" />
          <label className="file-pick">
            {codeFiles.length ? `${codeFiles.length} file(s): ${codeFiles.map((f) => f.name).join(", ")}` : "…or choose files"}
            <input type="file" multiple onChange={loadCode} />
          </label>
        </div>
      )}

      {(mode === "domain" || mode === "bulk") && (
        <div>
          <span className="field-label" id="profile-label">Profile</span>
          <div className="profile-options" role="group" aria-labelledby="profile-label">
            {domainProfiles.length === 0 && <span className="topbar-empty">loading…</span>}
            {domainProfiles.map(([key, p]) => (
              <button type="button" key={key} title={p.description}
                      className={`profile-chip ${profile === key ? "active" : ""}`}
                      onClick={() => setProfile(key)} aria-pressed={profile === key}>
                {key === "cve_watch" ? "CVE-watch" : key}
              </button>
            ))}
          </div>
          {guide && profiles[profile] && <p className="hint">{profiles[profile].description}</p>}
        </div>
      )}

      <details className="advanced" open={!guide ? true : undefined}>
        <summary>Options {guide && <span className="hint-inline">(optional)</span>}</summary>
        <div className="advanced-grid">
          {(mode === "domain" || mode === "bulk") && (
            <label>
              <span className="field-label">Crawl depth</span>
              <select className="field-select" value={opts.depth} onChange={set("depth")}>
                <option value="">Default (3)</option>
                {[1, 2, 3, 4, 5].map((d) => <option key={d} value={d}>{d}</option>)}
              </select>
            </label>
          )}
          {mode !== "code" && (
            <label>
              <span className="field-label">Max files</span>
              <input className="field-input" type="number" min="1" max="2000" placeholder="200"
                     value={opts.max_files} onChange={set("max_files")} />
            </label>
          )}
          <label>
            <span className="field-label">Re-scan</span>
            <select className="field-select" value={opts.monitor_hours} onChange={set("monitor_hours")}>
              {MONITOR.map((m) => <option key={m.label} value={m.value}>{m.label}</option>)}
            </select>
          </label>
        </div>

        {mode !== "code" && (
          <fieldset className="ext-set">
            <legend className="field-label">File types to collect</legend>
            {EXTENSIONS.map((ext) => (
              <label key={ext} className={`ext-chip${opts.extensions.includes(ext) ? " on" : ""}`}>
                <input type="checkbox" checked={opts.extensions.includes(ext)} onChange={() => toggleExt(ext)} />.{ext}
              </label>
            ))}
          </fieldset>
        )}

        <label>
          <span className="field-label">Keywords to highlight</span>
          <input className="field-input" placeholder="admin, internal, staging" value={opts.keywords}
                 onChange={set("keywords")} spellCheck={false} />
        </label>

        {mode !== "code" && (
          <>
            <label>
              <span className="field-label">Extra headers (authenticated scan)</span>
              <textarea className="field-input field-area" rows={2} value={opts.headers} onChange={set("headers")}
                        spellCheck={false} placeholder={"Authorization: Bearer …\nCookie: session=…"} />
            </label>
            {guide && <p className="hint">Sent with every request so logged-in pages and their JS get scanned. Shown masked afterwards.</p>}
            <label className="check">
              <input type="checkbox" checked={opts.waf_retry} onChange={set("waf_retry")} />
              Retry files a firewall blocks, as a browser
            </label>
            {guide && opts.waf_retry && (
              <p className="hint warn">Check the program allows this: some forbid getting around their WAF.</p>
            )}
          </>
        )}
      </details>

      {error && <div className="form-error" role="alert">{error}</div>}
      {notice && <div className="form-ok" role="status">{notice}</div>}
      <button className="btn-run" type="submit" disabled={busy}>
        {busy ? "Launching…" : mode === "bulk" ? "▶ Queue scans" : "▶ Run scan"}
      </button>
    </form>
  );
}
