import { useEffect, useState } from "react";
import { api } from "../api.js";

const EXAMPLES = [
  { name: "Internal token", pattern: "acme_(?:live|test)_[A-Za-z0-9]{24}", severity: "Critical" },
  { name: "Staging hosts", pattern: "[a-z0-9-]+\\.staging\\.example\\.com", severity: "Low" },
  { name: "Firebase URL", pattern: "[a-z0-9-]+\\.firebaseio\\.com", severity: "Medium" },
];

export default function RulesPage({ guide }) {
  const [rules, setRules] = useState(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ name: "", pattern: "", severity: "High" });
  const [sample, setSample] = useState("");
  const [matches, setMatches] = useState(null);
  const [formError, setFormError] = useState("");

  const load = () => api.rules().then(setRules).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  async function test() {
    setFormError("");
    try {
      setMatches((await api.testRule(form.pattern, sample)).matches);
    } catch (e) {
      setMatches(null);
      setFormError(e.message);
    }
  }

  async function add(e) {
    e.preventDefault();
    setFormError("");
    try {
      await api.addRule(form);
      setForm({ name: "", pattern: "", severity: "High" });
      setMatches(null);
      load();
    } catch (err) {
      setFormError(err.message);
    }
  }

  async function act(fn) {
    setError("");
    try {
      await fn();
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="page">
      <h1 className="page-title">Custom secret rules</h1>
      {guide && (
        <p className="hint">Your own patterns (Python regular expressions), checked against every downloaded JS file
          from the next scan on. A match becomes a finding with the severity you choose, and the matched text is
          shortened before it's stored. Use them for token formats TruffleHog doesn't know, like a company's own API keys.</p>
      )}

      <form className="rule-form" onSubmit={add}>
        <label>
          <span className="field-label">Name</span>
          <input className="field-input" value={form.name} maxLength={60} required
                 onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Internal token" />
        </label>
        <label className="grow">
          <span className="field-label">Pattern</span>
          <input className="field-input" value={form.pattern} required spellCheck={false}
                 onChange={(e) => setForm({ ...form, pattern: e.target.value })} placeholder="acme_live_[A-Za-z0-9]{24}" />
        </label>
        <label>
          <span className="field-label">Severity</span>
          <select className="field-select" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
            {["Critical", "High", "Medium", "Low"].map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
        <button className="btn-run" type="submit">Add rule</button>
      </form>
      <div className="rule-test">
        <label className="grow">
          <span className="field-label">Try it on sample text</span>
          <textarea className="field-input field-area" rows={2} value={sample} spellCheck={false}
                    onChange={(e) => setSample(e.target.value)} placeholder='const key = "acme_live_…"' />
        </label>
        <button type="button" className="filter-btn" onClick={test} disabled={!form.pattern}>Test pattern</button>
      </div>
      {formError && <div className="form-error" role="alert">{formError}</div>}
      {matches && (
        <div className="state" role="status">
          {matches.length ? <>Matches: {matches.map((m) => <code key={m} className="chip">{m}</code>)}</> : "No matches in the sample."}
        </div>
      )}
      {guide && (
        <p className="hint">Examples:{" "}
          {EXAMPLES.map((ex) => (
            <button key={ex.name} type="button" className="link-btn" onClick={() => setForm(ex)}>{ex.name}</button>
          ))}
        </p>
      )}

      {error && <div className="form-error" role="alert">{error}</div>}
      {!rules && !error && <div className="state" aria-busy="true">Loading rules…</div>}
      {rules && !rules.length && <div className="state">No rules yet. Add one above.</div>}
      {rules && rules.length > 0 && (
        <table>
          <thead><tr><th>On</th><th>Name</th><th>Pattern</th><th>Severity</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className={r.enabled ? "" : "muted"}>
                <td>
                  <input type="checkbox" checked={!!r.enabled} aria-label={`Enable ${r.name}`}
                         onChange={() => act(() => api.toggleRule(r.id, !r.enabled))} />
                </td>
                <td>{r.name}</td>
                <td className="mono value-cell">{r.pattern}</td>
                <td><span className={`badge ${r.severity}`}>{r.severity}</span></td>
                <td className="actions">
                  <button type="button" className="filter-btn"
                          onClick={() => window.confirm(`Delete rule "${r.name}"?`) && act(() => api.deleteRule(r.id))}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
